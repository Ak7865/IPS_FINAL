<#
.SYNOPSIS
Configure and manage additional IPS Compose nodes without duplicating identity,
data volumes, or host port bindings.

.EXAMPLE
./scripts/ips-nodes.ps1 configure -Count 3

.EXAMPLE
./scripts/ips-nodes.ps1 start -Node node-c

.EXAMPLE
./scripts/ips-nodes.ps1 status

.EXAMPLE
./scripts/ips-nodes.ps1 remove -Node node-c
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet("configure", "generate", "start", "stop", "status", "remove", "set-role")]
    [string]$Action,

    [Parameter()]
    [ValidateRange(2, 50)]
    [int]$Count,

    [Parameter()]
    [string]$Node,

    [Parameter()]
    [ValidateSet("ips", "victim", "attacker", "observer")]
    [string]$Role
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$configPath = Join-Path $repoRoot "config/nodes.json"
$config = Get-Content -Raw -LiteralPath $configPath | ConvertFrom-Json
$baseCompose = Join-Path $repoRoot $config.base_compose_file
$generatedCompose = Join-Path $repoRoot $config.generated_compose_file
$projectName = if ($env:IPS_COMPOSE_PROJECT) { $env:IPS_COMPOSE_PROJECT } else { $config.compose_project }

function Assert-Identity([string]$Value, [string]$Label) {
    if ($Value -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$') {
        throw "$Label must match 1-63 letters, digits, dots, underscores, or hyphens."
    }
}

function Read-ConfiguredNodes {
    $nodes = @()
    foreach ($id in @($config.configured_nodes)) {
        $node = $config.default_nodes | Where-Object { $_.node_id -eq $id } | Select-Object -First 1
        if (-not $node) {
            $node = $config.additional_nodes | Where-Object { $_.node_id -eq $id } | Select-Object -First 1
        }
        if (-not $node) { throw "Configured node '$id' has no identity/port record in config/nodes.json." }
        $nodes += $node
    }
    return $nodes
}

function Get-NextFreePort([int]$Start, [int[]]$Used) {
    $candidate = $Start
    while ($Used -contains $candidate) { $candidate++ }
    if ($candidate -lt 1024 -or $candidate -gt 65535) { throw "No valid host port remains from $Start." }
    return $candidate
}

function Get-NodeSuffix([int]$Index) {
    if ($Index -lt 26) { return ([char](97 + $Index)).ToString() }
    return ($Index + 1).ToString()
}

function Assert-NodeConfig($Nodes) {
    if (@($Nodes).Count -lt 2) { throw "At least the two default nodes must remain configured." }
    $ids = @()
    $orgIds = @()
    $orgNames = @()
    $ports = @()
    foreach ($item in @($Nodes)) {
        Assert-Identity ([string]$item.node_id) "NODE_ID"
        Assert-Identity ([string]$item.org_id) "ORG_ID"
        Assert-Identity ([string]$item.org_name) "ORG_NAME"
        if ($ids -contains $item.node_id) { throw "Duplicate NODE_ID '$($item.node_id)'." }
        if ($orgIds -contains $item.org_id) { throw "Duplicate ORG_ID '$($item.org_id)'." }
        if ($orgNames -contains $item.org_name) { throw "Duplicate ORG_NAME '$($item.org_name)'." }
        $ids += [string]$item.node_id
        $orgIds += [string]$item.org_id
        $orgNames += [string]$item.org_name
        foreach ($portName in @("ui_host_port", "api_host_port", "collector_host_port", "victim_host_port")) {
            $port = [int]$item.$portName
            if ($port -lt 1024 -or $port -gt 65535) { throw "Invalid port $port on $($item.node_id)." }
            if ($ports -contains $port) { throw "Host port $port is assigned more than once." }
            $ports += $port
        }
    }
}

function Save-NodeConfig($Nodes) {
    $config.configured_nodes = @($Nodes | ForEach-Object { [string]$_.node_id })
    $json = $config | ConvertTo-Json -Depth 12
    Set-Content -LiteralPath $configPath -Value $json -Encoding utf8
}

function New-GeneratedCompose($Nodes) {
    Assert-NodeConfig $Nodes
    $defaultIds = @($config.default_nodes | ForEach-Object { [string]$_.node_id })
    $extras = @($Nodes | Where-Object { $defaultIds -notcontains $_.node_id })
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add("name: ips-final")
    $lines.Add("")
    if ($extras.Count -eq 0) {
        $lines.Add("services: {}")
        $lines.Add("")
        $lines.Add("volumes: {}")
    } else {
        $nodeOrgPairs = @($Nodes | ForEach-Object { "$($_.node_id)=$($_.org_name)" }) -join ","
        $configuredAdmins = if ($config.PSObject.Properties.Name -contains "channel_admins" -and @($config.channel_admins).Count -gt 0) {
            @($config.channel_admins | ForEach-Object { [string]$_ })
        } else {
            @($config.default_nodes | ForEach-Object { [string]$_.org_name })
        }
        $channelAdmins = $configuredAdmins -join ","
        $lines.Add("services:")
        $lines.Add("  discovery:")
        $lines.Add("    environment:")
        $lines.Add("      DISCOVERY_NODE_ORGS: " + $nodeOrgPairs)
        $lines.Add("      DISCOVERY_CHANNEL_ADMINS: " + $channelAdmins)
        $lines.Add("")
        $composeVarPrefix = '$' + '{'
        $quote = [char]34
        foreach ($item in $extras) {
            $id = [string]$item.node_id
            $suffix = $id.ToUpperInvariant().Replace("-", "_")
            $roleValue = if ($item.PSObject.Properties.Name -contains "role" -and $item.role) { [string]$item.role } else { "ips" }
            $lines.Add("  " + $id + ":")
            $lines.Add("    build:")
            $lines.Add("      context: .")
            $lines.Add("      dockerfile: docker/ips-node/Dockerfile")
            $lines.Add("    image: ips-final-node:latest")
            $lines.Add("    init: true")
            $lines.Add("    restart: unless-stopped")
            $lines.Add("    stop_grace_period: 30s")
            $lines.Add("    cap_add: [NET_ADMIN, NET_RAW, SYS_NICE]")
            $lines.Add("    healthcheck:")
            $lines.Add("      test:")
            $lines.Add("        - CMD-SHELL")
            $lines.Add("        - >-")
            $lines.Add('          status=$$(curl -fsS http://127.0.0.1:8081/api/status) && echo "$$status" | grep -q ''"registered":true'' && echo "$$status" | grep -q ''"ordererRunning":true'' && echo "$$status" | grep -q ''"peerRunning":true'' && curl -fsS http://127.0.0.1:8080/healthz >/dev/null && pgrep -x Suricata-Main >/dev/null && curl -fsS http://127.0.0.1:8091/healthz >/dev/null && curl -fsS http://127.0.0.1:3001/healthz >/dev/null && fabric=$$(curl -fsS http://127.0.0.1:8091/api/v1/fabric/status) && echo "$$fabric" | grep -q ''"ready":true''')
            $lines.Add("      interval: 10s")
            $lines.Add("      timeout: 3s")
            $lines.Add("      retries: 12")
            $lines.Add("      start_period: 60s")
            $lines.Add("    depends_on:")
            $lines.Add("      discovery:")
            $lines.Add("        condition: service_healthy")
            $lines.Add("    environment:")
            $lines.Add("      TZ: UTC")
            $lines.Add('      API_PORT: "8081"')
            $lines.Add('      KRAP3_API_PORT: "8081"')
            $lines.Add('      IPS_AUTH_GATEWAY_PORT: "8080"')
            $lines.Add("      IPS_AUTH_NODE_TOKENS: /run/ips-auth-internal")
            $lines.Add("      IPS_AUTH_BOOTSTRAP_DIR: /run/ips-auth-bootstrap")
            $lines.Add('      IPS_ALLOW_BOOTSTRAP: "false"')
            $lines.Add('      IPS_ALLOW_CHANNEL_FIRST_REGISTER: "true"')
            $lines.Add('      UI_PORT: "3000"')
            $lines.Add("      DISCOVERY_URL: http://discovery:8090")
            $lines.Add('      SURICATA_COLLECTOR_PORT: "8091"')
            $lines.Add('      IPS_LAB_VICTIM_PORT: "8095"')
            $lines.Add("      SURICATA_INTERFACE: " + $composeVarPrefix + "SURICATA_INTERFACE:-eth0}")
            $lines.Add("      NODE_ID: " + $id)
            $lines.Add("      ORG_ID: " + [string]$item.org_id)
            $lines.Add("      ORG_NAME: " + [string]$item.org_name)
            $lines.Add("      IPS_NODE_ROLE: " + $composeVarPrefix + $suffix + "_ROLE:-" + $roleValue + "}")
            $lines.Add("      SURICATA_RULE_LIFECYCLE_ENABLED: " + $composeVarPrefix + $suffix + "_SURICATA_RULE_LIFECYCLE_ENABLED:-false}")
            $lines.Add("      SURICATA_RULE_APPROVAL_TOKEN: " + $composeVarPrefix + $suffix + "_SURICATA_RULE_APPROVAL_TOKEN:-}")
            $lines.Add("      SURICATA_RULE_APPROVER: " + $composeVarPrefix + $suffix + "_SURICATA_RULE_APPROVER:-}")
            $lines.Add("      IPS_PEER_TRUST_FILE: " + $composeVarPrefix + $suffix + "_IPS_PEER_TRUST_FILE:-/etc/ips-node/peers/trust.json}")
            $lines.Add("      IPS_PEER_OUTBOX_ENABLED: " + $composeVarPrefix + $suffix + "_IPS_PEER_OUTBOX_ENABLED:-false}")
            $lines.Add("      IPS_PEER_AUTO_APPLY_TRUSTED: " + $composeVarPrefix + $suffix + "_IPS_PEER_AUTO_APPLY_TRUSTED:-false}")
            $lines.Add("      IPS_PEER_SIGNING_PUBLIC_KEY_FILE: " + $composeVarPrefix + $suffix + "_IPS_PEER_SIGNING_PUBLIC_KEY_FILE:-}")
            $lines.Add("      IPS_PEER_SIGNING_PRIVATE_KEY_FILE: " + $composeVarPrefix + $suffix + "_IPS_PEER_SIGNING_PRIVATE_KEY_FILE:-}")
            $lines.Add("      IPS_PEER_SIGNING_KEY_ID: " + $composeVarPrefix + $suffix + "_IPS_PEER_SIGNING_KEY_ID:-}")
            $lines.Add("    ports:")
            $lines.Add("      - " + $quote + $config.host_bind_address + ":" + $item.ui_host_port + ":3001" + $quote)
            $lines.Add("      - " + $quote + $config.host_bind_address + ":" + $item.api_host_port + ":8080" + $quote)
            $lines.Add("      - " + $quote + $config.host_bind_address + ":" + $item.collector_host_port + ":8091" + $quote)
            $lines.Add("      - " + $quote + $config.host_bind_address + ":" + $item.victim_host_port + ":8095" + $quote)
            $lines.Add("    volumes:")
            $lines.Add("      - " + $id + "-database:/app/database")
            $lines.Add("      - " + $id + "-fabric-ledger:/app/blockchain/data")
            $lines.Add("      - " + $id + "-identity:/etc/ips-node")
            $lines.Add("      - " + $id + "-suricata-config:/var/lib/ips-node/suricata/config")
            $lines.Add("      - " + $id + "-suricata-rules:/var/lib/ips-node/suricata/rules")
            $lines.Add("      - " + $id + "-suricata-eve:/var/log/suricata")
            $lines.Add("      - ./secrets/ips-auth-internal/" + $id + ".token:/run/ips-auth-internal/" + $id + ".token:ro")
            $lines.Add("      - ./secrets/auth-bootstrap/" + $id + ".token:/run/ips-auth-bootstrap/" + $id + ".token:ro")
            $lines.Add("    networks: [ips-node-bridge]")
            $lines.Add("")
            $lines.Add("  " + $id + "-flowmeter:")
            $lines.Add("    build:")
            $lines.Add("      context: .")
            $lines.Add("      dockerfile: docker/cicflowmeter/Dockerfile")
            $lines.Add("    image: ips-final-cicflowmeter:latest")
            $lines.Add("    restart: unless-stopped")
            $lines.Add("    network_mode: service:" + $id)
            $lines.Add("    cap_add: [NET_ADMIN, NET_RAW]")
            $lines.Add("    environment: {TZ: UTC}")
            $lines.Add("    depends_on:")
            $lines.Add("      " + $id + ":")
            $lines.Add("        condition: service_healthy")
            $lines.Add("")
        }
        $lines.Add("volumes:")
        foreach ($item in $extras) {
            foreach ($volume in @("database", "fabric-ledger", "identity", "suricata-config", "suricata-rules", "suricata-eve")) {
                $lines.Add("  " + $item.node_id + "-" + $volume + ":")
            }
        }
    }
    Set-Content -LiteralPath $generatedCompose -Value ($lines -join [Environment]::NewLine) -Encoding utf8
}

function Invoke-Compose([string[]]$ComposeArgs) {
    $common = @("compose", "--project-directory", $repoRoot, "-p", $projectName, "-f", $baseCompose, "-f", $generatedCompose)
    & docker @common @ComposeArgs
    if ($LASTEXITCODE -ne 0) { throw "docker compose failed with exit code $LASTEXITCODE." }
}

function Get-NodeServices([string]$NodeId) {
    $configured = @(Read-ConfiguredNodes)
    if (@($configured | Where-Object { $_.node_id -eq $NodeId }).Count -eq 0) {
        throw "Node '$NodeId' is not configured. Run configure first."
    }
    return @($NodeId, ($NodeId + "-flowmeter"))
}

if ($Action -eq "configure") {
    if (-not $PSBoundParameters.ContainsKey("Count")) { throw "configure requires -Count N (2-50)." }
    $current = @(Read-ConfiguredNodes)
    if ($Count -lt $current.Count) {
        throw "Reducing the node count is not implicit. Use remove -Node for each additional node so containers stop safely and their volumes remain."
    }
    $knownIds = @($current | ForEach-Object { [string]$_.node_id })
    $usedPorts = @()
    foreach ($item in $current) {
        $usedPorts += [int]$item.ui_host_port
        $usedPorts += [int]$item.api_host_port
        $usedPorts += [int]$item.collector_host_port
        $usedPorts += [int]$item.victim_host_port
    }
    for ($index = $current.Count; $index -lt $Count; $index++) {
        $suffix = Get-NodeSuffix $index
        $nodeId = "node-" + $suffix
        $orgId = "org-node-" + $suffix
        $orgName = "Node" + $suffix.ToUpperInvariant()
        if ($knownIds -contains $nodeId) { throw "Node '$nodeId' already exists but is not configured; restore it explicitly or choose a different count." }
        $uiPort = Get-NextFreePort ([int]$config.additional_node_port_starts.ui) ([int[]]$usedPorts)
        $usedPorts += $uiPort
        $apiPort = Get-NextFreePort ([int]$config.additional_node_port_starts.api) ([int[]]$usedPorts)
        $usedPorts += $apiPort
        $collectorPort = Get-NextFreePort ([int]$config.additional_node_port_starts.collector) ([int[]]$usedPorts)
        $usedPorts += $collectorPort
        $victimPort = Get-NextFreePort ([int]$config.additional_node_port_starts.victim) ([int[]]$usedPorts)
        $usedPorts += $victimPort
        $newNode = [pscustomobject]@{
            node_id = $nodeId
            org_id = $orgId
            org_name = $orgName
            role = "ips"
            ui_host_port = $uiPort
            api_host_port = $apiPort
            collector_host_port = $collectorPort
            victim_host_port = $victimPort
        }
        $config.additional_nodes = @($config.additional_nodes) + @($newNode)
        $current += $newNode
        $knownIds += $nodeId
    }
    Assert-NodeConfig $current
    Save-NodeConfig $current
    New-GeneratedCompose $current
    Write-Host "Configured $($current.Count) nodes; generated Compose overlay at $($config.generated_compose_file)."
    foreach ($item in $current) {
        Write-Host ("{0} ({1}): UI http://127.0.0.1:{2} | API http://127.0.0.1:{3} | collector http://127.0.0.1:{4} | victim http://127.0.0.1:{5}" -f $item.node_id, $item.role, $item.ui_host_port, $item.api_host_port, $item.collector_host_port, $item.victim_host_port)
    }
    exit 0
}

$nodes = @(Read-ConfiguredNodes)
New-GeneratedCompose $nodes

switch ($Action) {
    "generate" {
        Write-Host "Generated Compose overlay for $($nodes.Count) configured nodes."
    }
    "start" {
        $prepareAuth = Join-Path $PSScriptRoot "prepare-auth-secrets.ps1"
        & $prepareAuth
        if ($Node) {
            $services = @(Get-NodeServices $Node)
            Invoke-Compose (@("up", "-d") + $services)
        } else {
            Invoke-Compose @("up", "-d")
        }
    }
    "stop" {
        if ($Node) {
            $services = @(Get-NodeServices $Node)
            [array]::Reverse($services)
            Invoke-Compose (@("stop") + $services)
        } else {
            Invoke-Compose @("stop")
        }
    }
    "status" {
        Invoke-Compose @("ps")
        Write-Host "Configured nodes and loopback URLs:"
        foreach ($item in $nodes) {
            $roleValue = if ($item.PSObject.Properties.Name -contains "role" -and $item.role) { [string]$item.role } else { "ips" }
            Write-Host ("{0} ({1}): UI http://127.0.0.1:{2} | API http://127.0.0.1:{3} | collector http://127.0.0.1:{4} | victim http://127.0.0.1:{5}" -f $item.node_id, $roleValue, $item.ui_host_port, $item.api_host_port, $item.collector_host_port, $item.victim_host_port)
        }
    }
    "set-role" {
        if (-not $Node) { throw "set-role requires -Node <node-id>." }
        if (-not $Role) { throw "set-role requires -Role <ips|victim|attacker|observer>." }
        $updated = $false
        foreach ($item in @($config.default_nodes) + @($config.additional_nodes)) {
            if ($item.node_id -eq $Node) {
                $item | Add-Member -NotePropertyName role -NotePropertyValue $Role -Force
                $updated = $true
            }
        }
        if (-not $updated) { throw "Node '$Node' was not found in config/nodes.json." }
        Save-NodeConfig $nodes
        New-GeneratedCompose $nodes
        Write-Host "Updated configured role for $Node to '$Role' in config/nodes.json."
    }
    "remove" {
        if (-not $Node) { throw "remove requires -Node node-c (or another configured additional node)." }
        if (@($config.default_nodes.node_id) -contains $Node) { throw "Default node '$Node' cannot be removed through this command." }
        $services = @(Get-NodeServices $Node)
        [array]::Reverse($services)
        Invoke-Compose (@("stop") + $services)
        Invoke-Compose (@("rm", "-f") + $services)
        $remaining = @($nodes | Where-Object { $_.node_id -ne $Node })
        if ($remaining.Count -eq $nodes.Count) { throw "Node '$Node' was not found; no config was changed." }
        $config.additional_nodes = @($config.additional_nodes | Where-Object { $_.node_id -ne $Node })
        Save-NodeConfig $remaining
        New-GeneratedCompose $remaining
        Write-Host "Removed the $Node containers and Compose registration. Its named Docker volumes were retained."
    }
}
