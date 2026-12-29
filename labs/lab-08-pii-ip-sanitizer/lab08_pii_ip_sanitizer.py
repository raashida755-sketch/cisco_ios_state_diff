import os
import re
import time
import json
import difflib
import argparse
from typing import List, Literal, Dict, Tuple
from pydantic import BaseModel, Field
from netmiko import ConnectHandler
from google import genai
from google.genai import types
from google.genai.errors import ServerError

# 1. Pydantic Data Contract
class RemediationReport(BaseModel):
    drift_summary: str = Field(description="Concise summary of sanitized configuration or state drift.")
    risk_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    rollback_commands: List[str] = Field(
        description="Exact Cisco IOS global configuration commands using the exact sanitized placeholders (e.g., [IP_1]). Do NOT include 'configure terminal' or 'end'."
    )
    confidence_score: float = Field(ge=0.0, le=1.0)

# 2. GNS3 R1 Connection Parameters
R1_DEVICE = {
    "device_type": "cisco_ios_telnet",
    "host": "127.0.0.1",
    "port": 5000,
    "username": "admin",
    "password": "cisco",
    "secret": "cisco",
}

BASELINE_FILE = os.path.join("labs", "lab-08-pii-ip-sanitizer", "baseline.json")
MODEL_CHAIN = ["gemini-3.5-flash-lite", "gemini-2.5-flash"]

# 3. Deterministic Reversible Sanitizer (Protects Client IPs, ASNs & Password Hashes)
def sanitize_diff(raw_diff: str) -> Tuple[str, Dict[str, str]]:
    """Replaces IPv4 addresses, BGP ASNs, and IOS secret hashes with reversible tokens."""
    token_to_real: Dict[str, str] = {}
    real_to_token: Dict[str, str] = {}

    def get_token(real_val: str, prefix: str) -> str:
        if real_val not in real_to_token:
            token = f"[{prefix}_{len(real_to_token) + 1}]"
            real_to_token[real_val] = token
            token_to_real[token] = real_val
        return real_to_token[real_val]

    # Scrub Cisco Type 5/8/9 password hashes first
    sanitized = re.sub(
        r"\$[1589]\$[A-Za-z0-9./$]+",
        lambda m: get_token(m.group(0), "SECRET_HASH"),
        raw_diff,
    )

    # Scrub all IPv4 addresses and subnet masks
    sanitized = re.sub(
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        lambda m: get_token(m.group(0), "IP"),
        sanitized,
    )

    # Scrub BGP Autonomous System numbers (fixed capture group avoids variable look-behind)
    sanitized = re.sub(
        r"\b(bgp|remote-as)\s+(\d+)\b",
        lambda m: f"{m.group(1)} {get_token(m.group(2), 'ASN')}",
        sanitized,
    )

    return sanitized, token_to_real

def desanitize_commands(commands: List[str], token_to_real: Dict[str, str]) -> List[str]:
    """Restores real client IP/ASN values locally before human approval."""
    restored = []
    for cmd in commands:
        clean_cmd = cmd
        for token, real_val in token_to_real.items():
            clean_cmd = clean_cmd.replace(token, real_val)
        restored.append(clean_cmd)
    return restored

def capture_telemetry(conn) -> dict:
    commands = ["show ip interface brief", "show ip route", "show running-config"]
    return {cmd: conn.send_command(cmd) for cmd in commands}

def compute_state_diff(baseline: dict, current: dict) -> str:
    baseline_lines = json.dumps(baseline, indent=2).splitlines()
    current_lines = json.dumps(current, indent=2).splitlines()
    diff = difflib.unified_diff(
        baseline_lines,
        current_lines,
        fromfile="baseline.json",
        tofile="current_state.json",
        lineterm="",
    )
    return "\n".join(diff)

def analyze_sanitized_diff(sanitized_diff: str) -> RemediationReport:
    """Sends ONLY anonymized telemetry to Gemini with 503 retry and fallback."""
    client = genai.Client(api_key=os.environ.get("GEMINI_API_KEY"))
    prompt = f"""
    You are a Senior Cisco Network Automation Engineer.
    Analyze the following ANONYMIZED unified diff between a golden baseline and current state.
    Notice that IP addresses and ASNs have been replaced with placeholders like [IP_1], [IP_2], [ASN_1].
    Preserve those exact placeholders in your rollback_commands output so our local engine can map them back.

    SANITIZED UNIFIED DIFF:
    {sanitized_diff}
    """

    last_error = None
    for model_name in MODEL_CHAIN:
        for attempt in range(1, 3):
            try:
                print(f"[*] Querying {model_name} with anonymized diff (attempt {attempt}/2)...")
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
                print(f"[!] {model_name} transient error ({e}). Retrying in 3s...")
                time.sleep(3)
        print(f"[!] Switching fallback model after {model_name} failed...")

    raise RuntimeError(f"All Gemini models failed: {last_error}")

def main():
    parser = argparse.ArgumentParser(description="Lab 08: Reversible IP/ASN Sanitizer + HITL Remediation")
    parser.add_argument("--baseline", action="store_true", help="Capture golden baseline on R1")
    parser.add_argument("--audit", action="store_true", help="Sanitize diff, query AI, restore IPs locally, and remediate")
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
                print(f"[!] Error: {BASELINE_FILE} not found. Run --baseline first.")
                return

            with open(BASELINE_FILE, "r", encoding="utf-8") as f:
                baseline_data = json.load(f)

            current_data = capture_telemetry(conn)
            raw_diff = compute_state_diff(baseline_data, current_data)

            if not raw_diff.strip():
                print("[OK] NO DRIFT DETECTED.")
                return

            # Step A: Anonymize before cloud LLM call
            sanitized_diff, token_map = sanitize_diff(raw_diff)

            print("\n=== SANITIZED DIFF SENT TO GEMINI (ZERO CLIENT IPs EXPOSED) ===")
            print(sanitized_diff)
            print(f"\n[*] Local Redaction Map ({len(token_map)} items kept strictly local): {token_map}")

            # Step B: Cloud AI Analysis on Scrubbed Data
            report = analyze_sanitized_diff(sanitized_diff)

            # Step C: Restore Real IPs Locally Before HITL Review
            executable_commands = desanitize_commands(report.rollback_commands, token_map)

            print("\n=== QUARANTINED REMEDIATION PLAN ===")
            print(f"Summary (Sanitized) : {report.drift_summary}")
            print(f"Risk Level          : {report.risk_level} (Confidence: {report.confidence_score})")
            print("AI Raw Commands (Tokenized):")
            for cmd in report.rollback_commands:
                print(f"  > {cmd}")
            print("Restored Executable Commands (Local De-Sanitized):")
            for cmd in executable_commands:
                print(f"  > {cmd}")

            # Step D: HITL Gate & Auto-Verify
            approval = input("\n[GUARDRAIL] Type APPROVE to push restored commands to R1: ").strip()
            if approval != "APPROVE":
                print("[ABORTED] No changes made to R1.")
                return

            print("\n[*] Pushing restored rollback commands via send_config_set()...")
            print(conn.send_config_set(executable_commands))

            post_data = capture_telemetry(conn)
            post_diff = compute_state_diff(baseline_data, post_data)
            if not post_diff.strip():
                print("[SUCCESS] AUTO-VERIFY PASSED: NO DRIFT DETECTED.")
            else:
                print("[WARNING] Residual drift remains:\n" + post_diff)

if __name__ == "__main__":
    main()
