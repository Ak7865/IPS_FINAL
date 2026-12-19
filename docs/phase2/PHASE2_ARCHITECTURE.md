# Phase 2 Architecture — Distributed AI-Powered IPS

Phase 2 extends **IPS-Final** non-destructively on branch `phase-2` (branched from verified Phase 1 commit `4432ad8cdb5c48db4d836e5a217f805d9545e5cb`), preserving all Phase 1 detection, Hyperledger Fabric, KRAP3, ML models, attacker `.exe`, and teammate contributions.

## 1. Phase 1 vs Phase 2 Overview

| Capability | Phase 1 (Preserved) | Phase 2 (Added) |
| --- | --- | --- |
| Signature Inspection | Suricata 8.0.8 AF_PACKET (`alert` mode) | Separate `ips-ai-generated.rules` + opt-in `SURICATA_IPS_MODE=inline` (`NFQUEUE` on victim port) |
| ML Detection | RF + XGBoost (CIC-IDS2017, 11 features) | Reproducible retraining (`src/training/train_phase2_improved.py`) + 7 PNG evaluation bundle (`src/evaluation/evaluate_phase2.py`) |
| AI Rule Generation | Manual/bounded Phase 1 rule proposals (`SID 9100000–9499999`) | Shared `ai-engine` service (`:18098`), Ollama (`lfm3:1.7b`), System 1 + System 2 agents, LangGraph `StateGraph` (`SID 9500000–9899999`) |
| Consensus | Channel admission & peer join consensus | Unanimous approval across ALL configured participating nodes on exact `(rule_id, version, rule_hash)` |
| Fabric Ledger | `DETECTION_EVENT`, `RULE_PROPOSED`, `RULE_APPLIED`, `RULE_ROLLED_BACK` | Added `RULE_VOTE`, `RULE_CONSENSUS`, `RULE_REVOKED` in `docker/ips-node/fabric/chaincode/main.go` |
| Dashboard | 4 tabs (`Node & Channels`, `Suricata Rules`, `Ledger Events`, `IPS Sensor`) | Added 5th tab **`AI IPS Rules`** wired strictly to live backend APIs |

## 2. AI Multi-System Architecture (Ollama + System 1 / System 2 + LangGraph)

```text
Suricata EVE Alert / ML Detection
              |
              v
      collect_alert
              |
              v
     deduplicate_check ----(duplicate)----> SKIPPED_DUPLICATE (END)
              |
              v
   System 1 Agent (Ollama lfm3:1.7b)
   [fast JSON indicator triage, never invents IPs/ports]
              |
              v
    Rule Generation Agent (SID 9500000-9899999)
              |
              v
   Static & Safety Rule Validator ----(invalid)----> record_rejected
   [size, 1-rule, action, SID range, lua/replace/shell block,
    wildcard drop block, evidence grounding, dup SID/hash/semantic]
              |
              v
   System 2 Agent (Ollama lfm3:1.7b)
   [independent skeptical review + non-overridable safety gates]
              |
              v
       risk_assessment ----(REJECT / NEEDS_REVIEW)----> record_rejected
              |
              v
     submit_consensus (broadcast to all configured nodes)
              |
   [Unanimous Approval Gate — SQLite WAL]
   - Single REJECT -> REJECTED (deployment blocked)
   - Offline/missing node -> PENDING / EXPIRED_TIMEOUT (threshold NEVER shrinks)
   - Duplicate vote / unauthorized voter / hash mismatch -> HTTP 409 / 403
              |
              v (ONLY when ALL configured members approve exact rule_hash)
   Deployment Graph:
     verify_consensus -> record_fabric -> deploy_suricata -> notify_dashboard
```

### Shared Ollama Setup (`lfm3:1.7b`)

`ai-engine` shares one host Ollama instance via `OLLAMA_BASE_URL=http://host.docker.internal:11434` (avoiding duplicate model downloads per node container).

- Configured target model: `lfm3:1.7b` (expected digest prefix `b36a103fe2f8`, ~1.1 GB)
- Pull command (after upgrading Ollama above `v0.17.1`):
  ```powershell
  ollama pull lfm3:1.7b
  ollama list
  ```
- **Observed environment limitation (verified):** Host Ollama `v0.17.1` returned HTTP `412` on `ollama pull lfm3:1.7b` requiring a newer Ollama release. Runtime override via `OLLAMA_MODEL=<installed-model>` is supported for testing without changing the default `lfm3:1.7b` configuration.

## 3. Non-Overlapping SID Ranges

- `99000001–99000021`: Phase 1 built-in lab probe rules (`phase3-probe.rules`)
- `9100000–9499999`: Phase 1 manual/bounded rule proposals
- `9500000–9899999`: Phase 2 AI-generated rules (`ips-ai-generated.rules`, managed exclusively by `AiRuleDeployer`)

## 4. Suricata Deployment Safety & Opt-In Inline IPS Mode

- Default (`SURICATA_IPS_MODE=ids`, `SURICATA_ALLOW_DROP_RULES=false`): AF_PACKET alert-only mode; `drop` rules are rejected by validator, System 2, and `AiRuleDeployer`.
- Opt-in inline lab mode (`SURICATA_IPS_MODE=inline`, `SURICATA_ALLOW_DROP_RULES=true`): `entrypoint.sh` routes only `tcp --dport ${IPS_LAB_VICTIM_PORT:-8095}` to `NFQUEUE --queue-num 0 --queue-bypass`.
- Deployment sequence: consensus proof check -> SHA-256 hash check -> SID range & wildcard-drop check -> staged write -> `suricata -T` validation -> backup -> atomic `os.replace` -> `suricatasc ruleset-reload-rules` -> active rule-count verification -> automatic rollback on any failure.

## 5. AI Engine API Endpoints (`:18098`, proxied via `/ai/*`)

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/healthz` | Service readiness & configured model |
| `GET` | `/api/v1/ai/status` | Live Ollama reachability, `lfm3:1.7b` status, System 1/2, LangGraph run counts, members, errors |
| `GET` | `/api/v1/ai/rules` | All proposals with approval counts, validation & deployment status |
| `GET` | `/api/v1/ai/rules/{rule_id}` | Full rule details, System 1/2 JSON, votes, Fabric tx refs, deployment history |
| `POST` | `/api/v1/ai/rules/generate` | Run LangGraph proposal pipeline on a real alert / ML detection |
| `POST` | `/api/v1/ai/rules/{rule_id}/vote` | Submit authenticated `APPROVE` / `REJECT` vote bound to `(rule_id, version, rule_hash)` |
| `POST` | `/api/v1/ai/rules/{rule_id}/deploy` | Execute consensus-gated deployment graph (409 unless unanimously approved) |
| `POST` | `/api/v1/ai/rules/{rule_id}/revoke` | Revoke rule with actor & reason audit trail |
| `GET` / `POST` | `/api/v1/ai/members` | View members + audit log, or explicitly update membership with actor & reason |
| `POST` | `/api/v1/ai/members/{node_id}/health` | Update observed node `ONLINE`/`OFFLINE` state |
| `GET` | `/api/v1/ai/ml/status` | Phase 2 evaluation metrics (or honest Phase 1 baseline when dataset is absent) |
| `GET` | `/api/v1/ai/ml/images/{filename}` | Serve real PNG artifacts from `ml/evaluation/latest/` |
| `GET` | `/api/v1/ai/suricata/status` | Fleet AI rule deployment state from each node collector |

## 6. ML Retraining Pipeline (`src/training/train_phase2_improved.py`)

When the CIC-IDS2017 CSV splits are available locally:

```powershell
py -3.13 src/training/train_phase2_improved.py `
  --train-csv datasets/splits/cicids2017_v2/binary/train.csv `
  --test-csv datasets/splits/cicids2017_v2/binary/test.csv
```

Outputs generated strictly from actual held-out predictions into `ml/evaluation/runs/<UTC-TS>/` and copied to `ml/evaluation/latest/`:
`confusion_matrix.png`, `train_vs_val_performance.png`, `roc_curve.png`, `precision_recall_curve.png`, `feature_importance.png`, `model_comparison.png`, `classification_report.png`, `metrics.json`, and `evaluation_summary.md`.
Phase 1 production models under `ml/models/binary/` and `ml/models/multiclass/` are never overwritten; improved models save to `ml/models/phase2/` only when passing the promotion gate.

## 7. Multi-Node Docker Commands

```powershell
# Validate merged compose configuration
docker compose --project-directory . -p ips-final -f compose.ips-nodes.yml -f config/ips-nodes.generated.yml config --quiet

# Build and start full stack including ai-engine
docker compose --project-directory . -p ips-final -f compose.ips-nodes.yml -f config/ips-nodes.generated.yml up -d --build

# Start/restart/inspect individual services
docker compose --project-directory . -p ips-final -f compose.ips-nodes.yml -f config/ips-nodes.generated.yml up -d node-a node-b node-c ai-engine
docker compose --project-directory . -p ips-final -f compose.ips-nodes.yml -f config/ips-nodes.generated.yml logs -f ai-engine
docker compose --project-directory . -p ips-final -f compose.ips-nodes.yml -f config/ips-nodes.generated.yml restart node-b
docker compose --project-directory . -p ips-final -f compose.ips-nodes.yml -f config/ips-nodes.generated.yml down
```

## 8. Testing Commands & Troubleshooting

- **Phase 2 AI / Consensus / LangGraph / Deployer Tests (Python 3.14+ with `langgraph`):**
  `python -m unittest tests.test_ai_rule_validation tests.test_ai_consensus tests.test_ai_rule_deployer tests.test_ai_langgraph -v`
- **Phase 2 ML Pipeline Smoke Test (Python 3.13 with `scikit-learn` + `xgboost-cpu==3.4.1`):**
  `py -3.13 -m unittest tests.test_phase2_ml_pipeline -v`
- **Phase 1 Regression Suite:**
  `py -3.13 -m unittest discover -s tests -p "test_*.py" -q` (note: `test_feature_profile` requires `scapy`, installed inside the `cicflowmeter` Docker container).
- **Troubleshooting:**
  - `ollama_model_missing` / HTTP `412`: upgrade host Ollama beyond `v0.17.1`, then run `ollama pull lfm3:1.7b`.
  - `PENDING_DATASET` in ML Monitoring panel: mount/provide CIC-IDS2017 CSV splits and run `src/training/train_phase2_improved.py`.
  - `unanimous_approval_required` (HTTP `409`): one or more configured nodes have not approved the exact `(rule_id, version, rule_hash)`. Do not bypass consensus; inspect node health in the **AI IPS Rules** tab.
