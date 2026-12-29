import os
import time
import json
import difflib
import argparse
from typing import List, Literal
from pydantic import BaseModel, Field
from netmiko import ConnectHandler
from google import genai
from google.genai import types
from google.genai.errors import ServerError

# 1. Pydantic Data Contract
class RemediationReport(BaseModel):
    drift_summary: str = Field(description="Concise summary of configuration or state drift detected.")
    risk_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    rollback_commands: List[str] = Field(
        description="Exact Cisco IOS global configuration commands to revert the drift. Do NOT include 'configure terminal' or 'end'."
    )
    confidence_score: float = Field(ge=0.0, le=1.0)

# 2. GNS3 R1 Connection Parameters (Authenticated)
R1_DEVICE = {
    "device_type": "cisco_ios_telnet",
    "host": "127.0.0.1",
    "port": 5000,
    "username": "admin",
    "password": "cisco",
    "secret": "cisco",
}

BASELINE_FILE = "baseline.json"
MODEL_CHAIN = ["gemini-3.5-flash-lite", "gemini-2.5-flash"]

def capture_telemetry(conn) -> dict:
    """Collects key operational and configuration state from R1."""
    commands = [
        "show ip interface brief",
        "show ip route",
        "show running-config"
    ]
    bundle = {}
    for cmd in commands:
        bundle[cmd] = conn.send_command(cmd)
    return bundle

def compute_state_diff(baseline: dict, current: dict) -> str:
    """Computes a unified diff between baseline and current telemetry bundles."""
    baseline_lines = json.dumps(baseline, indent=2).splitlines()
    current_lines = json.dumps(current, indent=2).splitlines()
    diff = difflib.unified_diff(
        baseline_lines,
        current_lines,
        fromfile="baseline.json",
        tofile="current_state.json",
        lineterm=""
    )
    return "\n".join(diff)

def analyze_drift_with_gemini(diff_text: str) -> RemediationReport:
    """Uses Gemini structured outputs with automatic 503 retry and model fallback."""
    client = genai.Client(api_key=os.environ.get("GEMINI_API_KEY"))
    prompt = f"""
    You are a Senior Cisco Network Automation Engineer.
    Analyze the following unified diff between a golden baseline and the current router state.
    Identify any unauthorized configuration or state drift, and provide the exact Cisco IOS
    configuration commands needed to restore the baseline state.

    UNIFIED DIFF:
    {diff_text}
    """

    last_error = None
    for model_name in MODEL_CHAIN:
        for attempt in range(1, 3):
            try:
                print(f"[*] Querying {model_name} (attempt {attempt}/2)...")
                response = client.models.generate_content(
                    model=model_name,
                    contents=prompt,
                    config=types.GenerateContentConfig(
                        response_mime_type="application/json",
                        response_schema=RemediationReport,
                        temperature=0.1,
                    ),
                )
                return RemediationReport.model_validate_json(response.text)
            except ServerError as e:
                last_error = e
                print(f"[!] {model_name} returned transient server error ({e}). Retrying in 3s...")
                time.sleep(3)
        print(f"[!] Switching fallback model after {model_name} failed...")

    raise RuntimeError(f"All Gemini models failed after retries: {last_error}")

def main():
    parser = argparse.ArgumentParser(description="Lab 06: HITL Approved Remediation & Auto-Verify")
    parser.add_argument("--baseline", action="store_true", help="Capture and save golden baseline")
    parser.add_argument("--audit", action="store_true", help="Audit drift and trigger HITL remediation")
    args = parser.parse_args()

    if not args.baseline and not args.audit:
        parser.print_help()
        return

    print("[*] Connecting to GNS3 R1 (127.0.0.1:5000)...")
    with ConnectHandler(**R1_DEVICE) as conn:
        conn.enable()

        if args.baseline:
            telemetry = capture_telemetry(conn)
            with open(BASELINE_FILE, "w", encoding="utf-8") as f:
                json.dump(telemetry, f, indent=2)
            print(f"[+] Golden baseline saved to {BASELINE_FILE}.")
            return

        if args.audit:
            if not os.path.exists(BASELINE_FILE):
                print(f"[!] Error: {BASELINE_FILE} not found. Run with --baseline first.")
                return

            with open(BASELINE_FILE, "r", encoding="utf-8") as f:
                baseline_data = json.load(f)

            current_data = capture_telemetry(conn)
            diff_output = compute_state_diff(baseline_data, current_data)

            if not diff_output.strip():
                print("[OK] NO DRIFT DETECTED. Router matches baseline.")
                return

            print("\n[!] DRIFT DETECTED:\n")
            print(diff_output)

            print("\n[*] Sending diff to Gemini for rollback synthesis...")
            report = analyze_drift_with_gemini(diff_output)

            print("\n=== QUARANTINED REMEDIATION PLAN ===")
            print(f"Summary    : {report.drift_summary}")
            print(f"Risk Level : {report.risk_level} (Confidence: {report.confidence_score})")
            print("Proposed Rollback Commands:")
            for cmd in report.rollback_commands:
                print(f"  > {cmd}")

            # 3. Human-in-the-Loop (HITL) Approval Gate
            print("\n[GUARDRAIL] Execution paused. Mutating commands require explicit human sign-off.")
            approval = input("Type APPROVE to push rollback commands to R1 (anything else aborts): ").strip()

            if approval != "APPROVE":
                print("[ABORTED] Remediation cancelled by operator. No changes made to R1.")
                return

            # 4. Execute Approved Remediation
            print("\n[*] Pushing approved rollback commands via send_config_set()...")
            config_output = conn.send_config_set(report.rollback_commands)
            print(config_output)

            # 5. Closed-Loop Auto-Verification
            print("\n[*] Re-verifying R1 state against baseline...")
            post_data = capture_telemetry(conn)
            post_diff = compute_state_diff(baseline_data, post_data)

            if not post_diff.strip():
                print("[SUCCESS] AUTO-VERIFY PASSED: NO DRIFT DETECTED.")
            else:
                print("[WARNING] Residual drift still present after remediation:")
                print(post_diff)

if __name__ == "__main__":
    main()
