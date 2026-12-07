# Attacker EXE Build Record

## Source and original preservation

- Original source: `attack_simulator/` (left unchanged by this rebuild).
- Original executable path: `attack_simulator/dist/IPS_Attack_Simulator.exe` (preserved).
- Separate build source: `attack_simulator/docker-lab-build/`.
- Separate output: `attack_simulator/docker-lab-build/artifact/IPS_Attack_Simulator.exe`.
- Build command: `& .\attack_simulator\docker-lab-build\build-docker-lab-exe.ps1`.

## Toolchain

- Python: 3.13.11 from the repository `.venv`.
- PyInstaller: 6.22.3.
- customtkinter: 6.0.0.
- requests: 2.34.2.
- Pillow: 13.0.0.
- Build source pins: `attack_simulator/docker-lab-build/requirements-build.lock.txt`.

## Verification state

- Build result: PASS, PyInstaller 6.22.3 completed successfully.
- New artifact size: 22,097,001 bytes.
- New artifact SHA-256: `16FFEA2549CED25B9281AA0FFC1C989BD07EF377AAED0C4598F97C91FA6FCDC9`.
- Authenticode: unsigned.
- PyInstaller archive inspection found `config/simulator_config.json` and copied GUI assets; the executable was not launched.
- PyInstaller emitted a non-Windows `darkdetect` AppKit hook warning and a Windows resource-update retry warning, then completed successfully.

Original executables (both preserved and re-hashed after the build):

| Path | Size | SHA-256 |
| --- | ---: | --- |
| `attack_simulator/dist/IPS_Attack_Simulator.exe` | 22,098,845 | `5F9EBE0B9B39A16699B085B83348FF31BE0A7430CFB0C11173AB10A25E46151D` |
| `attack_simulator/dist/IPS_Attack_Simulator_old.exe` | 22,098,979 | `D1BD7B8CE46FF6D69B921F8EF4C4998727948FA7A2387A82786D74D9CA6A2BB9` |

No executable has been launched and no attack traffic has been sent. Full runtime verification remains pending an isolated victim service at `127.0.0.1:28085`.
