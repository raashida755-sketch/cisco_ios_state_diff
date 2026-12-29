## AI-Augmented Network Triage & Guardrail Architecture (Labs 01–07)

A progressive, production-hardened Cisco IOS automation pipeline combining deterministic guardrails (`difflib`, regex allowlists, Pydantic schemas, and Human-in-the-Loop approval gates) with Gemini structured outputs (`gemini-3.5-flash-lite` with `gemini-2.5-flash` fallback).

### Engineering Progression Ledger

| Lab | Module & Path | Core Capabilities | Verified Engineering Outcome |
| :--- | :--- | :--- | :--- |
| **Lab 01** | `labs/lab-01-chaos-audit/lab01_chaos_audit.py` | Gemini API (`gemini-3.5-flash-lite`), TextFSM parsing, Chaos Monkey error handling | Live Cisco IOS telemetry parsing with resilient `TIMEOUT_ERROR` and `AUTH_ERROR` exception handling. |
| **Lab 02** | `labs/lab-02-pydantic-triage/lab02_pydantic_triage.py` | Pydantic `BaseModel` structured JSON contract | Enforced deterministic `NetworkTriageReport` schema (`root_cause`, `risk_level`, `ios_commands`, `confidence_score`). |
| **Lab 03** | `labs/lab-03-readonly-guardrail/lab03_readonly_guardrail.py` | Deterministic regex command allowlist (`audit_ios_commands`) | Strictly permits read-only `show` commands while blocking mutating CLI instructions before execution. |
| **Lab 04** | `labs/lab-04-multi-command-correlator/lab04_multi_command_correlator.py` | Multi-command operational & config correlation | Correlated `show ip interface brief`, `show ip route`, and `show running-config` to catch blackholed static route `172.16.50.0/24` via `10.99.99.254` (`HIGH` risk, `0.99` confidence). |
| **Lab 05** | `labs/lab-05-state-diff-triage/lab05_state_diff_triage.py` | Two-phase state diffing (`--baseline` vs. `--audit`) via `difflib.unified_diff` | Isolated `Loopback0` state changes and static route additions (`1.0` confidence) while quarantining rollback commands. |
| **Lab 06** | `labs/lab-06-hitl-remediation/lab06_hitl_remediation.py` | Human-in-the-Loop (`APPROVE`) gate, `send_config_set()`, closed-loop auto-verify, `503` model fallback | Paused execution for explicit operator `APPROVE` sign-off, pushed rollback CLI, and re-verified `NO DRIFT DETECTED` with automatic `503` retry/fallback. |
| **Lab 07** | `labs/lab-07-multi-device-inventory/lab07_multi_device_triage.py` | YAML inventory (`inventory.yaml`), `ThreadPoolExecutor` concurrency, device-scoped HITL (`APPROVE <HOSTNAME>`) | Scaled fleet telemetry across `R1` and `R2` concurrently; skipped clean nodes (`0` LLM tokens spent) and auto-verified `R2` rollback after `APPROVE R2`. |

### Quickstart Execution (Multi-Device Fleet Audit)

```bash
# 1. Capture golden baselines concurrently across all inventory routers
python labs/lab-07-multi-device-inventory/lab07_multi_device_triage.py --baseline

# 2. Audit fleet for state drift and trigger device-scoped HITL remediation
python labs/lab-07-multi-device-inventory/lab07_multi_device_triage.py --audit
```
