# Contributor / Coding Rules

- Follow these docs; flag contradictions before redesigning.
- Work in small changes; inspect read-only before writing.
- Preserve original KRAP3, ML model/files, teammate GitHub source, and attacker `.exe`.
- Review teammate repo URL, license, pinned commit, dependencies, build/test instructions before integration.
- Never run destructive cleanup/build scripts without review and verified backup.
- Attack tests (DoS, DDoS, brute force, SQLi) only in the isolated authorized lab, with bounded intensity.
- No secrets in code/logs/commits; use environment or secret files.
- Do not claim tests, detection, synchronization, or blocking without evidence.
- Rule installation and update verification fail closed.
- Test signature validation, replay prevention, idempotency, invalid rules, rollback, and reconnect sync.
- When guiding the operator, provide one command at a time and wait for output.
