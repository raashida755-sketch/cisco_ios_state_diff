import os
import sys
import json
import time
import hashlib
import argparse
from datetime import datetime, timezone
from typing import Dict, Any, Optional

# Import guarded core functions (Lab 10) and webhook dispatcher (Lab 16)
ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LAB10_DIR = os.path.join(ROOT_DIR, "labs", "lab-10-unified-cli-orchestrator")
LAB16_DIR = os.path.join(ROOT_DIR, "labs", "lab-16-chatops-webhook-alerting")

for _d in (LAB10_DIR, LAB16_DIR):
    if _d not in sys.path:
        sys.path.insert(0, _d)

from netguard_cli import (
    DEFAULT_INVENTORY,
    BASELINE_DIR,
    load_inventory,
    collect_device_telemetry,
    compute_state_diff,
    sanitize_diff,
    desanitize_commands,
    analyze_sanitized_diff,
    validate_rollback_safety,
)
from netguard_webhook_alerter import (
    DEFAULT_MOCK_PORT,
    DEFAULT_WEBHOOK_URL,
    start_mock_webhook_server,
    build_noc_alert_payload,
    dispatch_webhook_alert,
)

STATE_DIR = os.path.join(os.path.dirname(__file__), "state")
STATE_FILE = os.path.join(STATE_DIR, "watchdog_state.json")

def load_watchdog_state() -> Dict[str, Any]:
    if not os.path.exists(STATE_FILE):
        return {}
    with open(STATE_FILE, "r", encoding="utf-8") as f:
        return json.load(f)

def save_watchdog_state(state: Dict[str, Any]) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)

def diff_fingerprint(raw_diff: str) -> str:
    return hashlib.sha256(raw_diff.encode("utf-8")).hexdigest()[:16]

def run_watchdog_cycle(
    cycle_num: int,
    webhook_url: str,
    state: Dict[str, Any],
    target_device: Optional[str] = None,
) -> Dict[str, Any]:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    print(f"\n[CYCLE {cycle_num} | {ts}] Polling fleet telemetry...")

    devices = load_inventory(DEFAULT_INVENTORY, target_device=target_device)
    for dev in devices:
        name = dev["name"]
        baseline_path = os.path.join(BASELINE_DIR, f"{name}.json")
        if not os.path.exists(baseline_path):
            print(f"  [{name}] Missing baseline — skipping.")
            continue

        with open(baseline_path, "r", encoding="utf-8") as f:
            baseline_bundle = json.load(f)

        _, current_bundle, err = collect_device_telemetry(dev)
        if err:
            print(f"  [{name}] UNREACHABLE: {err}")
            continue

        raw_diff = compute_state_diff(name, baseline_bundle, current_bundle)
        prev_record = state.get(name, {"status": "CLEAN", "diff_hash": None})

        # Case 1: Router is CLEAN
        if not raw_diff.strip():
            if prev_record.get("status") == "DRIFTED":
                print(f"  [{name}] RECOVERED -> Sending DRIFT_RESOLVED closure alert.")
                recovery_payload = {
                    "alert_type": "CISCO_IOS_DRIFT_RESOLVED",
                    "severity": "INFO",
                    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                    "device": name,
                    "previous_diff_hash": prev_record.get("diff_hash"),
                    "message": f"{name} matches golden baseline again. Incident closed.",
                }
                dispatch_webhook_alert(webhook_url, recovery_payload)
            else:
                print(f"  [{name}] CLEAN — 0 LLM tokens spent.")

            state[name] = {
                "status": "CLEAN",
                "diff_hash": None,
                "last_checked_utc": ts,
            }
            continue

        # Case 2: Router is DRIFTED — check SHA-256 fingerprint for deduplication
        current_hash = diff_fingerprint(raw_diff)
        if (
            prev_record.get("status") == "DRIFTED"
            and prev_record.get("diff_hash") == current_hash
        ):
            print(
                f"  [{name}] DRIFTED (hash={current_hash}) — DUPLICATE SUPPRESSED "
                "(0 LLM tokens spent, awaiting local HITL approval)."
            )
            state[name]["last_checked_utc"] = ts
            continue

        # Case 3: Brand-new or mutated drift -> run full sanitized AI triage + alert
        print(f"  [{name}] NEW DRIFT DETECTED (hash={current_hash}) — triaging & alerting...")
        sanitized_diff, token_map = sanitize_diff(raw_diff)
        report = analyze_sanitized_diff(name, sanitized_diff)
        restored_cmds = desanitize_commands(report.rollback_commands, token_map)
        is_safe, safety_msg = validate_rollback_safety(restored_cmds)

        payload = build_noc_alert_payload(
            device_name=name,
            risk_level=report.risk_level,
            confidence_score=report.confidence_score,
            drift_summary=report.drift_summary,
            redacted_tokens=len(token_map),
            rollback_commands=restored_cmds,
            safety_status="PASSED" if is_safe else f"BLOCKED ({safety_msg})",
        )
        payload["diff_hash"] = current_hash

        if dispatch_webhook_alert(webhook_url, payload):
            print(f"  [{name}] Alert dispatched (hash={current_hash}).")

        state[name] = {
            "status": "DRIFTED",
            "diff_hash": current_hash,
            "risk_level": report.risk_level,
            "last_alerted_utc": ts,
            "last_checked_utc": ts,
        }

    save_watchdog_state(state)
    return state

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Lab 19: Continuous Drift Watchdog Daemon")
    parser.add_argument("--interval", type=int, default=15, help="Seconds between polling cycles.")
    parser.add_argument(
        "--max-cycles",
        type=int,
        default=2,
        help="Number of polling cycles to run (0 = run forever until Ctrl+C).",
    )
    parser.add_argument("--webhook-url", default=DEFAULT_WEBHOOK_URL)
    parser.add_argument(
        "--start-mock-server",
        action="store_true",
        help="Start local mock NOC receiver on 127.0.0.1:8787.",
    )
    parser.add_argument("--reset-state", action="store_true", help="Clear saved watchdog state first.")
    args = parser.parse_args()

    if args.reset_state and os.path.exists(STATE_FILE):
        os.remove(STATE_FILE)

    mock_srv = None
    if args.start_mock_server:
        mock_srv = start_mock_webhook_server(DEFAULT_MOCK_PORT)
        print(f"[*] Mock NOC webhook receiver listening on {DEFAULT_WEBHOOK_URL}")

    watchdog_state = load_watchdog_state()
    cycle = 0
    try:
        while args.max_cycles == 0 or cycle < args.max_cycles:
            cycle += 1
            watchdog_state = run_watchdog_cycle(cycle, args.webhook_url, watchdog_state)
            if args.max_cycles != 0 and cycle >= args.max_cycles:
                break
            print(f"[*] Sleeping {args.interval}s before next polling cycle...")
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\n[*] Watchdog stopped by operator.")
    finally:
        if mock_srv:
            time.sleep(0.2)
            mock_srv.shutdown()
