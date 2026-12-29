import os
import sys
import json
import time
import argparse
import threading
import urllib.request
import urllib.error
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Dict, Any, Optional

# Import guarded core functions directly from Lab 10
LAB10_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "lab-10-unified-cli-orchestrator")
)
if LAB10_DIR not in sys.path:
    sys.path.insert(0, LAB10_DIR)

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

DEFAULT_MOCK_PORT = 8787
DEFAULT_WEBHOOK_URL = f"http://127.0.0.1:{DEFAULT_MOCK_PORT}/noc-alerts"

# ===========================================================================
# 1. Local Mock NOC Webhook Receiver (Simulates Slack / Teams / PagerDuty)
# ===========================================================================
class MockNOCWebhookHandler(BaseHTTPRequestHandler):
    received_alerts = []

    def do_POST(self):
        content_length = int(self.headers.get("Content-Length", 0))
        raw_body = self.rfile.read(content_length).decode("utf-8")
        try:
            payload = json.loads(raw_body)
        except json.JSONDecodeError:
            payload = {"raw": raw_body}

        MockNOCWebhookHandler.received_alerts.append(payload)

        print("\n" + "=" * 72)
        print(f"[NOC WEBHOOK RECEIVER] Incoming Alert on {self.path}")
        print("=" * 72)
        print(json.dumps(payload, indent=2))
        print("=" * 72 + "\n")

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"status": "accepted", "channel": "#noc-incidents"}')

    def log_message(self, format, *args):
        # Suppress default noisy HTTP access logs
        return

def start_mock_webhook_server(port: int = DEFAULT_MOCK_PORT) -> HTTPServer:
    server = HTTPServer(("127.0.0.1", port), MockNOCWebhookHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server

# ===========================================================================
# 2. Sanitized NOC Incident Payload Builder & Dispatcher
# ===========================================================================
def build_noc_alert_payload(
    device_name: str,
    risk_level: str,
    confidence_score: float,
    drift_summary: str,
    redacted_tokens: int,
    rollback_commands: list,
    safety_status: str,
) -> Dict[str, Any]:
    """Build a structured, Slack/Teams-compatible ChatOps alert card."""
    severity_emoji = {
        "HIGH": "CRITICAL",
        "MEDIUM": "WARNING",
        "LOW": "INFO",
    }.get(risk_level.upper(), "WARNING")

    return {
        "alert_type": "CISCO_IOS_CONFIG_DRIFT",
        "severity": severity_emoji,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "device": device_name,
        "privacy_guardrail": {
            "sanitized_before_llm": True,
            "redacted_tokens_count": redacted_tokens,
        },
        "triage": {
            "risk_level": risk_level,
            "confidence_score": confidence_score,
            "summary": drift_summary,
        },
        "remediation": {
            "blocklist_validation": safety_status,
            "quarantined_ios_commands": rollback_commands,
            "hitl_approval_command": (
                f"python labs/lab-10-unified-cli-orchestrator/netguard_cli.py "
                f"--mode remediate --device {device_name}"
            ),
        },
    }

def dispatch_webhook_alert(webhook_url: str, payload: Dict[str, Any], timeout: int = 5) -> bool:
    """Send JSON alert card via HTTP POST with clean error handling."""
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        webhook_url,
        data=data,
        headers={"Content-Type": "application/json", "User-Agent": "NetGuard-Alerter/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300
    except urllib.error.URLError as exc:
        print(f"[ERROR] Failed to dispatch webhook to {webhook_url}: {exc}")
        return False

# ===========================================================================
# 3. Fleet Audit + Conditional Webhook Alerting Pipeline
# ===========================================================================
def run_audit_and_alert(webhook_url: str, target_device: Optional[str] = None) -> int:
    devices = load_inventory(DEFAULT_INVENTORY, target_device=target_device)
    if not devices:
        print(f"[ERROR] No matching devices found for target={target_device}")
        return 0

    alerts_sent = 0
    for dev in devices:
        name = dev["name"]
        baseline_path = os.path.join(BASELINE_DIR, f"{name}.json")
        if not os.path.exists(baseline_path):
            print(f"[{name}] Missing golden baseline. Run Lab 10 '--mode baseline' first.")
            continue

        with open(baseline_path, "r", encoding="utf-8") as f:
            baseline_bundle = json.load(f)

        _, current_bundle, err = collect_device_telemetry(dev)
        if err:
            print(f"[{name}] UNREACHABLE: {err}")
            continue

        raw_diff = compute_state_diff(name, baseline_bundle, current_bundle)
        if not raw_diff.strip():
            print(f"[{name}] CLEAN — 0 LLM tokens spent, no alert dispatched.")
            continue

        print(f"[{name}] DRIFT DETECTED — running sanitized AI triage & dispatching alert...")
        sanitized_diff, token_map = sanitize_diff(raw_diff)
        report = analyze_sanitized_diff(name, sanitized_diff)
        restored_commands = desanitize_commands(report.rollback_commands, token_map)
        is_safe, safety_msg = validate_rollback_safety(restored_commands)

        payload = build_noc_alert_payload(
            device_name=name,
            risk_level=report.risk_level,
            confidence_score=report.confidence_score,
            drift_summary=report.drift_summary,
            redacted_tokens=len(token_map),
            rollback_commands=restored_commands,
            safety_status="PASSED" if is_safe else f"BLOCKED ({safety_msg})",
        )

        if dispatch_webhook_alert(webhook_url, payload):
            print(f"[{name}] Webhook alert delivered successfully to {webhook_url}")
            alerts_sent += 1

    return alerts_sent

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Lab 16: NetGuard ChatOps / Webhook Alerter")
    parser.add_argument(
        "--webhook-url",
        default=DEFAULT_WEBHOOK_URL,
        help="Target Slack/Discord/Teams or custom webhook URL.",
    )
    parser.add_argument(
        "--start-mock-server",
        action="store_true",
        help="Spin up a temporary local HTTP receiver on 127.0.0.1:8787 for offline testing.",
    )
    parser.add_argument("--device", default=None, help="Optional single device filter (e.g., R2).")
    args = parser.parse_args()

    mock_srv = None
    if args.start_mock_server:
        mock_srv = start_mock_webhook_server(DEFAULT_MOCK_PORT)
        print(f"[*] Started local mock NOC webhook receiver at {DEFAULT_WEBHOOK_URL}")

    total = run_audit_and_alert(webhook_url=args.webhook_url, target_device=args.device)
    print(f"[*] Run complete. Total webhook alerts dispatched: {total}")

    if mock_srv:
        time.sleep(0.2)
        mock_srv.shutdown()
