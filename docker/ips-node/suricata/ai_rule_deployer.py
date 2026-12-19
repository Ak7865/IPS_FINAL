"""Fail-closed deployer for unanimously approved AI-generated Suricata rules.

Keeps AI-generated rules in a separate file (ips-ai-generated.rules) so Phase 1
probe rules and default distro rules are never modified or overwritten.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from rule_lifecycle import RuleLifecycleError, RuleSetState, rule_sid


AI_SID_MIN = 9_500_000
AI_SID_MAX = 9_899_999
SID_RE = re.compile(r"(?:^|;)\s*sid\s*:\s*(\d+)\s*(?=;|$)")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _normalize_rule(rule: str) -> str:
    return " ".join(rule.strip().split())


class AiRuleDeployer:
    """Atomically deploys, validates, reloads, revokes, and rolls back AI Suricata rules."""

    def __init__(
        self,
        *,
        ai_rule_file: Path,
        validate_ruleset: Callable[[Path], bool],
        reload_rules: Callable[[], bool],
        active_state: Callable[[], RuleSetState],
        allow_drop_rules: bool = False,
        backup_dir: Path | None = None,
    ) -> None:
        self.ai_rule_file = Path(ai_rule_file)
        self.backup_dir = Path(backup_dir) if backup_dir else self.ai_rule_file.parent / "backups"
        self.validate_ruleset = validate_ruleset
        self.reload_rules = reload_rules
        self.active_state = active_state
        self.allow_drop_rules = bool(allow_drop_rules)
        self._lock = threading.Lock()
        self.last_deployment: dict[str, Any] | None = None
        self.last_reload_result: dict[str, Any] | None = None
        self.validation_failures: int = 0
        self.ai_rule_file.parent.mkdir(parents=True, exist_ok=True)
        if not self.ai_rule_file.exists():
            self.ai_rule_file.write_text("# AI-generated Suricata rules (unanimous consensus required)\n", encoding="utf-8")

    def _active_lines(self) -> list[str]:
        if not self.ai_rule_file.is_file():
            return []
        text = self.ai_rule_file.read_text(encoding="utf-8")
        return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]

    def _extract_sid(self, line: str) -> int | None:
        m = SID_RE.search(line)
        return int(m.group(1)) if m else None

    def _atomic_write(self, content: str) -> None:
        fd, tmp_name = tempfile.mkstemp(prefix=".ai-rules-", suffix=".tmp", dir=self.ai_rule_file.parent)
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            tmp.chmod(0o644)
            os.replace(tmp, self.ai_rule_file)
        finally:
            tmp.unlink(missing_ok=True)

    def _backup(self) -> Path:
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        dest = self.backup_dir / f"{self.ai_rule_file.name}.{ts}.bak"
        shutil.copy2(self.ai_rule_file, dest)
        return dest

    def _restore(self, backup_file: Path) -> None:
        content = backup_file.read_text(encoding="utf-8")
        self._atomic_write(content)
        self.reload_rules()

    def status(self) -> dict[str, Any]:
        lines = self._active_lines()
        sids = [self._extract_sid(ln) for ln in lines]
        state = self.active_state()
        return {
            "ai_rule_file": str(self.ai_rule_file),
            "allow_drop_rules": self.allow_drop_rules,
            "ai_rule_count": len(lines),
            "active_ai_sids": [s for s in sids if s is not None],
            "active_ai_rules": lines,
            "loaded_rules": state.loaded,
            "failed_rules": state.failed,
            "validation_failures": self.validation_failures,
            "last_deployment": self.last_deployment,
            "last_reload_result": self.last_reload_result,
        }

    def deploy_approved_rule(
        self,
        *,
        rule_id: str,
        rule_content: str,
        rule_hash: str,
        consensus_status: str,
        approved_nodes: list[str],
        participating_nodes: list[str],
        version: int = 1,
        revision: int = 1,
    ) -> dict[str, Any]:
        # Hard consensus gate — never deploy unapproved or partially approved rules.
        if consensus_status not in {"APPROVED", "DEPLOYED"}:
            raise RuleLifecycleError("consensus_not_approved", 409)
        participants = {str(n).strip() for n in participating_nodes if str(n).strip()}
        approvers = {str(n).strip() for n in approved_nodes if str(n).strip()}
        if not participants or not participants.issubset(approvers):
            raise RuleLifecycleError("unanimous_approval_required", 409)

        computed_hash = hashlib.sha256(_normalize_rule(rule_content).encode("utf-8")).hexdigest()
        if computed_hash != rule_hash:
            self.validation_failures += 1
            raise RuleLifecycleError("rule_hash_mismatch", 409)

        try:
            sid = rule_sid(rule_content, allow_drop_rules=self.allow_drop_rules)
        except RuleLifecycleError:
            self.validation_failures += 1
            raise
        if not (AI_SID_MIN <= sid <= AI_SID_MAX):
            self.validation_failures += 1
            raise RuleLifecycleError("ai_sid_out_of_range", 400)

        # Reject overly broad wildcard drop rules.
        cleaned = rule_content.strip()
        if cleaned.lower().startswith("drop ") and re.search(r"^drop\s+\S+\s+(?:any|\$EXTERNAL_NET)\s+\S+\s*->\s*(?:any|\$HOME_NET)\s+any\b", cleaned, re.IGNORECASE):
            self.validation_failures += 1
            raise RuleLifecycleError("drop_rule_too_broad", 400)

        with self._lock:
            existing_lines = self._active_lines()
            for ln in existing_lines:
                esid = self._extract_sid(ln)
                if esid == sid:
                    if _normalize_rule(ln) == _normalize_rule(cleaned):
                        return {
                            "status": "DEPLOYED",
                            "idempotent": True,
                            "rule_id": rule_id,
                            "sid": sid,
                            "version": version,
                            "revision": revision,
                            "rule_hash": computed_hash,
                            "detail": "already_active",
                        }
                    raise RuleLifecycleError("duplicate_sid_conflict", 409)

            before_state = self.active_state()
            if before_state.failed != 0:
                raise RuleLifecycleError("active_ruleset_has_failures", 503)

            previous_text = self.ai_rule_file.read_text(encoding="utf-8")
            candidate_text = previous_text.rstrip() + ("\n" if previous_text.strip() else "") + f"# rule_id={rule_id} v={version} rev={revision} deployed_at={_utc_now()}\n{cleaned}\n"

            fd, staged_name = tempfile.mkstemp(prefix=".ai-stage-", suffix=".rules", dir=self.ai_rule_file.parent)
            staged = Path(staged_name)
            try:
                with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
                    stream.write(candidate_text)
                    stream.flush()
                    os.fsync(stream.fileno())
                if not self.validate_ruleset(staged):
                    self.validation_failures += 1
                    self.last_reload_result = {"ok": False, "reason": "suricata_config_test_failed", "at": _utc_now()}
                    raise RuleLifecycleError("suricata_validation_failed", 422)
            finally:
                staged.unlink(missing_ok=True)

            backup = self._backup()
            self._atomic_write(candidate_text)
            try:
                reloaded = bool(self.reload_rules())
                after_state = self.active_state()
                if not reloaded or after_state.failed != 0 or after_state.loaded < before_state.loaded + 1:
                    self._restore(backup)
                    self.last_reload_result = {"ok": False, "reason": "reload_verification_failed_rolled_back", "at": _utc_now()}
                    raise RuleLifecycleError("reload_failed_rolled_back", 503)
            except RuleLifecycleError:
                raise
            except Exception as exc:
                self._restore(backup)
                self.last_reload_result = {"ok": False, "reason": f"exception_rolled_back:{type(exc).__name__}", "at": _utc_now()}
                raise RuleLifecycleError("reload_exception_rolled_back", 503) from exc

            now = _utc_now()
            self.last_reload_result = {
                "ok": True,
                "loaded_before": before_state.loaded,
                "loaded_after": after_state.loaded,
                "failed": after_state.failed,
                "at": now,
            }
            self.last_deployment = {
                "rule_id": rule_id,
                "sid": sid,
                "version": version,
                "revision": revision,
                "rule_hash": computed_hash,
                "backup_file": str(backup),
                "deployed_at": now,
                "status": "DEPLOYED",
            }
            return {
                "status": "DEPLOYED",
                "rule_id": rule_id,
                "sid": sid,
                "version": version,
                "revision": revision,
                "rule_hash": computed_hash,
                "loaded_before": before_state.loaded,
                "loaded_after": after_state.loaded,
                "failed_rules": after_state.failed,
                "backup_file": str(backup),
                "detail": f"loaded {before_state.loaded}->{after_state.loaded}",
            }

    def revoke_sid(self, sid: int) -> dict[str, Any]:
        with self._lock:
            original = self.ai_rule_file.read_text(encoding="utf-8")
            kept: list[str] = []
            removed = False
            lines = original.splitlines()
            i = 0
            while i < len(lines):
                ln = lines[i]
                stripped = ln.strip()
                if stripped.startswith("#") and i + 1 < len(lines) and self._extract_sid(lines[i + 1]) == sid:
                    removed = True
                    i += 2
                    continue
                if not stripped.startswith("#") and self._extract_sid(stripped) == sid:
                    removed = True
                    i += 1
                    continue
                kept.append(ln)
                i += 1
            if not removed:
                return {"status": "NOT_FOUND", "sid": sid}
            backup = self._backup()
            new_text = "\n".join(kept).rstrip() + "\n"
            self._atomic_write(new_text)
            if not self.reload_rules() or self.active_state().failed != 0:
                self._restore(backup)
                raise RuleLifecycleError("revoke_reload_failed_rolled_back", 503)
            self.last_reload_result = {"ok": True, "action": "revoke", "sid": sid, "at": _utc_now()}
            return {"status": "REVOKED", "sid": sid, "backup_file": str(backup)}


def create_system_ai_rule_deployer(
    *,
    ai_rule_file: Path,
    config_file: Path,
    interface: str,
    log_dir: Path,
    socket_path: Path,
    allow_drop_rules: bool = False,
    ips_mode: str = "ids",
) -> AiRuleDeployer:
    """Build AiRuleDeployer wired to the container's pinned Suricata 8 CLI."""
    import json as _json
    import subprocess as _subprocess

    def _validate(staged_file: Path) -> bool:
        cmd = ["suricata", "-T"]
        if ips_mode != "inline":
            cmd.append(f"--af-packet={interface}")
        cmd.extend(["-c", str(config_file), "-S", str(staged_file), "-l", str(log_dir), "--init-errors-fatal"])
        res = _subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
        return res.returncode == 0

    def _socket_cmd(command: str) -> dict | list:
        res = _subprocess.run(["suricatasc", "-c", command, str(socket_path)], capture_output=True, text=True, timeout=20, check=False)
        if res.returncode != 0:
            raise RuntimeError("suricatasc_unavailable")
        return _json.loads(res.stdout)

    def _reload() -> bool:
        resp = _socket_cmd("ruleset-reload-rules")
        return isinstance(resp, dict) and resp.get("return", "OK") == "OK" and resp.get("message") is not None

    def _active_state() -> RuleSetState:
        resp = _socket_cmd("ruleset-stats")
        rows = resp.get("message") if isinstance(resp, dict) else resp
        if isinstance(rows, dict):
            rows = [rows]
        if not isinstance(rows, list) or not rows:
            raise RuntimeError("suricata_ruleset_stats_unavailable")
        loaded = sum(int(r["rules_loaded"]) for r in rows if isinstance(r, dict))
        failed = sum(int(r["rules_failed"]) for r in rows if isinstance(r, dict))
        failed_resp = _socket_cmd("ruleset-failed-rules")
        f_rows = failed_resp.get("message") if isinstance(failed_resp, dict) else failed_resp
        if isinstance(f_rows, list):
            failed += len(f_rows)
        return RuleSetState(loaded=loaded, failed=failed)

    return AiRuleDeployer(
        ai_rule_file=ai_rule_file,
        validate_ruleset=_validate,
        reload_rules=_reload,
        active_state=_active_state,
        allow_drop_rules=allow_drop_rules,
    )
