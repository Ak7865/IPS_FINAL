# UI/UX Design

Use existing KRAP3 UI where practical. Keep MVP to tabs: Overview, Events, Rules, Sync, Attack Tests.

## Overview
Node cards show node ID, API/Suricata/database/Fabric/sync health. Counters show alerts, ML detections, candidate/validated/applied rules, and sync status.

## Events
Filter by node, category (DoS, DDoS, brute force, SQLi), severity, source, and time. Show source/destination, timestamp, detection source, sanitized details, and test run ID.

## Rules
Show SID, revision, hash, origin, validation result, active verification, and lifecycle state. Require confirmation for apply/rollback.

## Sync
Show peer, last contact/version, signature verification, local validation, apply result, and errors. Label local ledger separately from imported update.

## Attack tests
Show category, attacker app/version, target, test ID, expected/observed detection, rule state, sync state, and independently verified blocking.

Mark mock data SIMULATED. Never display “blocked” solely because an alert fired.
