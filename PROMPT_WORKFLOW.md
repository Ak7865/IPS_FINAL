# Prompt Workflow

Run prompts individually. Provide actual repo/source context; ask for inspection before edits.

## 1 — PRD
“Review PRD.md. Keep the MVP deadline-focused and include DoS, DDoS, brute force, and SQLi. Separate confirmed existing behavior from planned features. Ask before changing scope.”

## 2 — GitHub teammate code
“Inspect the teammate repository read-only. Report URL, license, commit SHA, runtime, entry points, dependencies, build/tests, and safe integration boundary. Do not copy or modify anything yet.”

## 3 — Attacker EXE
“Inspect the attacker application documentation/source if available. Identify its version, configuration, target settings, and expected traffic for DoS, DDoS, brute force, and SQLi. Preserve the original EXE; do not execute until the authorized isolated target and bounded test plan are confirmed.”

## 4 — Docker skeleton
“Implement only the two-node Compose skeleton per ARCHITECTURE.md: one container per logical node, multiple processes inside, unique IDs, separate volumes, bridge network, health checks. Preserve original project/model/binary. Report changed files and actual tests.”

## 5 — Suricata + ML
“Inspect actual Suricata and ML schemas first. Suricata alert → persist and skip ML for same flow; otherwise send documented features to existing ML. Do not invent routes/features or generate/deploy ML rules.”

## 6 — Rule lifecycle
“Implement candidate validation, policy check, backup, atomic install, reload, active verification, and rollback. No automatic deployment. Test invalid and valid rules in the isolated lab.”

## 7 — Fabric sync
“Create independent Fabric network/ledger per node. Implement application-level signed/versioned update exchange; verify signature, origin, hash, version, replay, policy, and local syntax. Record imported update in receiver's own ledger. Do not merge ledgers.”

## 8 — Attack evidence
“Prepare bounded, authorized lab tests for DoS, DDoS, brute force, and SQLi using the project attacker EXE. Record test ID, target, time, expected/observed detection, event evidence, rule/sync state, and independently verified blocking. Do not claim results without evidence.”

## 9 — Final audit
“Audit against PRD and plan. Mark each criterion PASS/FAIL/NOT TESTED with evidence. Check hardcoded secrets, destructive scripts, model/binary preservation, duplicate ML submission, rule rollback, signature/replay handling, and false blocking claims. Do not modify files during audit.”
