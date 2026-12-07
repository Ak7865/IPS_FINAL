# Separate Docker-Lab Simulator Build

This directory is an isolated copy of the attacker source used to create a new lab-only executable. The original `attack_simulator` source and both existing `attack_simulator/dist` executables are preserved.

## Safety limits in this copy

- Default and only permitted target: `127.0.0.1:28085`, intended for a separately approved Docker-published victim service on the Windows host.
- The IP validator accepts only `127.0.0.1`; the port validator accepts only `28085`.
- Maximum duration: 30 seconds. Maximum request rate: 2 requests/second. DoS mode uses one worker. Brute-force mode is capped at 8 attempts with at least 1 second between requests.
- There is no DDoS mode. The DoS mode is a single-host bounded HTTP load run.
- Synthetic ML flow posts, `NODE_TOKEN`, and the old `192.168.56.*:8765` target were removed from this copy. A run does not claim an ML detection.
- The project currently has no dedicated victim bound to port 28085. The EXE must not be run against a KRAP3/IPS node, its UI, or its API.

## Build

The build script uses the project `.venv` and writes only to this copy's `artifact/` and `work/` directories:

```powershell
& .\attack_simulator\docker-lab-build\build-docker-lab-exe.ps1
```

The output path is `attack_simulator/docker-lab-build/artifact/IPS_Attack_Simulator.exe`. The build record with Python/package versions and hashes is in `ATTACK_SIMULATOR_BUILD_RECORD.md`.

The build completed. PyInstaller's archive listing contains the copied config and GUI assets; the EXE has not been launched. It is unsigned.

No attack-category traffic has been run. A dedicated isolated victim service and separate runtime authorization are required before exercising the binary.
