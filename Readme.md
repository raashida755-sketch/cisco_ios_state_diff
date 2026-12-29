## AI-Augmented Network Triage & Guardrail Architecture (Labs 01–10)

A complete, production-hardened Cisco IOS automation suite combining deterministic guardrails (`difflib`, regex allowlists, reversible IP/ASN/hash anonymization, catastrophic command blocklists, Pydantic schemas, and device-scoped Human-in-the-Loop approval gates) with Gemini structured outputs (`gemini-3.5-flash-lite` with `gemini-2.5-flash` fallback).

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
| **Lab 08** | `labs/lab-08-pii-ip-sanitizer/lab08_pii_ip_sanitizer.py` | Reversible regex anonymizer (`[IP_n]`, `[ASN_n]`, `[SECRET_HASH_n]`) + local de-sanitizer | Scrubbed 13 sensitive tokens before Gemini analysis and restored exact Cisco IOS rollback commands locally prior to HITL sign-off. |
| **Lab 09** | `labs/lab-09-client-report-generator/lab09_client_report_generator.py` | End-to-end sanitized fleet audit + automated Markdown client deliverable (`reports/audit_report_*.md`) | Combined concurrent multi-device diffing, local IP/ASN redaction, `APPROVE R2` remediation, and timestamped client compliance reporting. |
| **Lab 10** | `labs/lab-10-unified-cli-orchestrator/netguard_cli.py` | Unified production CLI (`baseline` / `dry-run` / `remediate`), `--device` filter, catastrophic command blocklist, live terminal dashboard | Wrapped the full suite into a single production tool with zero-touch `dry-run` reporting and blocklist-protected `--device` HITL remediation. |

### Quickstart Execution (`netguard_cli.py`)

```bash
# 1. Capture golden baselines concurrently across all inventory routers
python labs/lab-10-unified-cli-orchestrator/netguard_cli.py --mode baseline

# 2. Read-only fleet audit + terminal dashboard + client Markdown report (zero config changes)
python labs/lab-10-unified-cli-orchestrator/netguard_cli.py --mode dry-run

# 3. Targeted device remediation with safety blocklist, HITL gate, and auto-verification
python labs/lab-10-unified-cli-orchestrator/netguard_cli.py --mode remediate --device R2
```
