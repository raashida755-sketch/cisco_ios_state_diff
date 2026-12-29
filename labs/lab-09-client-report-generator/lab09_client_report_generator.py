import os
import re
import time
import json
import yaml
import difflib
import argparse
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Literal, Dict, Any, Tuple
from pydantic import BaseModel, Field
from netmiko import ConnectHandler
from google import genai
from google.genai import types
from google.genai.errors import ServerError

class RemediationReport(BaseModel):
    device_name: str = Field(description="Hostname or inventory name of the affected router.")
    drift_summary: str = Field(description="Concise summary of sanitized configuration or state drift.")
    risk_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    rollback_commands: List[str] = Field(
        description="Exact Cisco IOS global configuration commands using the exact sanitized placeholders (e.g., [IP_1]). Do NOT include 'configure terminal' or 'end'."
    )
    confidence_score: float = Field(ge=0.0, le=1.0)

LAB_DIR = os.path.join("labs", "lab-09-client-report-generator")
INVENTORY_FILE = os.path.join(LAB_DIR, "inventory.yaml")
BASELINE_DIR = os.path.join(LAB_DIR, "baselines")
REPORT_DIR = os.path.join(LAB_DIR, "reports")
MODEL_CHAIN = ["gemini-3.5-flash-lite", "gemini-2.5-flash"]

def sanitize_diff(raw_diff: str) -> Tuple[str, Dict[str, str]]:
    token_to_real: Dict[str, str] = {}
    real_to_token: Dict[str, str] = {}

    def get_token(real_val: str, prefix: str) -> str:
        if real_val not in real_to_token:
            token = f"[{prefix}_{len(real_to_token) + 1}]"
            real_to_token[real_val] = token
            token_to_real[token] = real_val
        return real_to_token[real_val]

    sanitized = re.sub(
        r"\$[1589]\$[A-Za-z0-9./$]+",
        lambda m: get_token(m.group(0), "SECRET_HASH"),
        raw_diff,
    )
    sanitized = re.sub(
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        lambda m: get_token(m.group(0), "IP"),
        sanitized,
    )
    sanitized = re.sub(
        r"\b(bgp|remote-as)\s+(\d+)\b",
        lambda m: f"{m.group(1)} {get_token(m.group(2), 'ASN')}",
        sanitized,
    )
    return sanitized, token_to_real

def desanitize_commands(commands: List[str], token_to_real: Dict[str, str]) -> List[str]:
    restored = []
    for cmd in commands:
        clean_cmd = cmd
        for token, real_val in token_to_real.items():
            clean_cmd = clean_cmd.replace(token, real_val)
        restored.append(clean_cmd)
    return restored

def load_inventory(path: str) -> List[Dict[str, Any]]:
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    return data.get("devices", [])

def collect_device_telemetry(device: Dict[str, Any]) -> Tuple[str, dict | None, str | None]:
    name = device["name"]
    conn_params = {k: v for k, v in device.items() if k != "name"}
    commands = ["show ip interface brief", "show ip route", "show running-config"]
    try:
        with ConnectHandler(**conn_params) as conn:
            conn.enable()
            bundle = {cmd: conn.send_command(cmd) for cmd in commands}
        return name, bundle, None
    except Exception as exc:
        return name, None, str(exc)

def compute_state_diff(device_name: str, baseline: dict, current: dict) -> str:
    baseline_lines = json.dumps(baseline, indent=2).splitlines()
    current_lines = json.dumps(current, indent=2).splitlines()
    diff = difflib.unified_diff(
        baseline_lines,
        current_lines,
        fromfile=f"{device_name}_baseline.json",
        tofile=f"{device_name}_current.json",
        lineterm="",
    )
    return "\n".join(diff)

def analyze_sanitized_diff(device_name: str, sanitized_diff: str) -> RemediationReport:
    client = genai.Client(api_key=os.environ.get("GEMINI_API_KEY"))
    prompt = (
        f"You are a Senior Cisco Network Automation Engineer.\n"
        f"Analyze the ANONYMIZED unified diff for router '{device_name}' between its golden baseline and current state.\n"
        f"Preserve placeholders like [IP_1], [IP_2], [ASN_1] in your rollback_commands output.\n\n"
        f"SANITIZED UNIFIED DIFF ({device_name}):\n{sanitized_diff}"
    )

    last_error = None
    for model_name in MODEL_CHAIN:
        for attempt in range(1, 3):
            try:
                print(f"[{device_name}] Querying {model_name} with anonymized diff (attempt {attempt}/2)...")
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
                print(f"[{device_name}] Transient error ({e}). Retrying in 3s...")
                time.sleep(3)
        print(f"[{device_name}] Switching fallback model after {model_name} failed...")

    raise RuntimeError(f"[{device_name}] All Gemini models failed: {last_error}")
def remediate_and_verify(device: Dict[str, Any], baseline_data: dict, commands: List[str]) -> str:
    name = device["name"]
    conn_params = {k: v for k, v in device.items() if k != "name"}
    with ConnectHandler(**conn_params) as conn:
        conn.enable()
        print(f"\n[{name}] Pushing approved rollback commands via send_config_set()...")
        print(conn.send_config_set(commands))

        post_bundle = {
            cmd: conn.send_command(cmd)
            for cmd in ["show ip interface brief", "show ip route", "show running-config"]
        }
        post_diff = compute_state_diff(name, baseline_data, post_bundle)
        if not post_diff.strip():
            print(f"[SUCCESS] [{name}] AUTO-VERIFY PASSED: NO DRIFT DETECTED.")
            return "APPROVED & AUTO-VERIFIED (NO RESIDUAL DRIFT)"
        print(f"[WARNING] [{name}] Residual drift remains:\n{post_diff}")
        return "APPROVED (RESIDUAL DRIFT DETECTED)"

def write_markdown_report(audit_records: List[Dict[str, Any]], timestamp_str: str) -> str:
    os.makedirs(REPORT_DIR, exist_ok=True)
    safe_ts = timestamp_str.replace(":", "-").replace(" ", "_")
    report_path = os.path.join(REPORT_DIR, f"audit_report_{safe_ts}.md")
    fence = chr(96) * 3

    total = len(audit_records)
    drifted = sum(1 for r in audit_records if r["status"] != "CLEAN")

    lines = [
        "# Cisco IOS Network Configuration & State Drift Audit Report",
        "",
        f"- **Audit Timestamp:** {timestamp_str}",
        "- **Lead Engineer:** Raashid Ahmad (AI-Augmented Network Automation)",
        f"- **Devices Audited:** {total} ({total - drifted} Clean, {drifted} Drifted)",
        "- **Privacy Guardrail:** Reversible IP/ASN/Hash Sanitization Enabled (Zero Client IPs Sent to Cloud LLM)",
        "",
        "## Executive Fleet Summary",
        "",
        "| Device | Drift Status | Risk Level | Confidence | Operator Action & Verification |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]

    for rec in audit_records:
        lines.append(
            f"| **{rec['device']}** | {rec['status']} | {rec['risk_level']} | {rec['confidence']} | {rec['action_result']} |"
        )

    lines.extend(["", "## Detailed Findings & Remediation Log", ""])

    for rec in audit_records:
        lines.append(f"### Device: `{rec['device']}`")
        if rec["status"] == "CLEAN":
            lines.append("- **Status:** No configuration or routing drift detected against golden baseline (`0` LLM tokens spent).")
            lines.append("")
            continue

        lines.append(f"- **Risk Level:** `{rec['risk_level']}` (AI Confidence: `{rec['confidence']}`)")
        lines.append(f"- **Sanitized Tokens Redacted Locally:** `{rec['redacted_count']}` sensitive items scrubbed before cloud analysis")
        lines.append(f"- **Root-Cause Summary (Sanitized):** {rec['summary']}")
        lines.append(f"- **Final Disposition:** **{rec['action_result']}**")
        lines.append("- **Proposed Cisco IOS Rollback Commands:**")
        lines.append(f"{fence}ios")
        for cmd in rec["commands"]:
            lines.append(cmd)
        lines.append(fence)
        lines.append("")

    with open(report_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    return report_path

def main():
    parser = argparse.ArgumentParser(description="Lab 09: Fleet Audit, Sanitizer, HITL & Client Report Generator")
    parser.add_argument("--baseline", action="store_true", help="Capture golden baselines across all inventory devices")
    parser.add_argument("--audit", action="store_true", help="Run sanitized fleet audit, HITL remediation, and generate .md report")
    args = parser.parse_args()

    if not args.baseline and not args.audit:
        parser.print_help()
        return

    os.makedirs(BASELINE_DIR, exist_ok=True)
    devices = load_inventory(INVENTORY_FILE)
    device_map = {d["name"]: d for d in devices}

    print(f"[*] Loaded {len(devices)} devices from {INVENTORY_FILE}: {', '.join(device_map.keys())}")
    results = {}
    with ThreadPoolExecutor(max_workers=len(devices)) as executor:
        futures = {executor.submit(collect_device_telemetry, dev): dev["name"] for dev in devices}
        for future in as_completed(futures):
            name, bundle, err = future.result()
            if err:
                print(f"[ERROR] [{name}] Telemetry failed: {err}")
            else:
                results[name] = bundle
                print(f"[+] [{name}] Telemetry captured.")

    if args.baseline:
        for name, bundle in results.items():
            out_path = os.path.join(BASELINE_DIR, f"{name}.json")
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(bundle, f, indent=2)
            print(f"[+] Saved baseline -> {out_path}")
        return

    if args.audit:
        timestamp_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        audit_records: List[Dict[str, Any]] = []

        for name in sorted(results.keys()):
            current_bundle = results[name]
            baseline_path = os.path.join(BASELINE_DIR, f"{name}.json")
            if not os.path.exists(baseline_path):
                print(f"[!] [{name}] Missing baseline ({baseline_path}). Run --baseline first.")
                continue

            with open(baseline_path, "r", encoding="utf-8") as f:
                baseline_bundle = json.load(f)

            raw_diff = compute_state_diff(name, baseline_bundle, current_bundle)
            if not raw_diff.strip():
                print(f"[OK] [{name}] NO DRIFT DETECTED (0 tokens spent).")
                audit_records.append({
                    "device": name,
                    "status": "CLEAN",
                    "risk_level": "NONE",
                    "confidence": "N/A",
                    "action_result": "NO ACTION REQUIRED",
                })
                continue

            sanitized_diff, token_map = sanitize_diff(raw_diff)
            print(f"\n[!] [{name}] DRIFT DETECTED ({len(token_map)} sensitive tokens redacted locally).")
            report = analyze_sanitized_diff(name, sanitized_diff)
            executable_commands = desanitize_commands(report.rollback_commands, token_map)

            print(f"\n=== QUARANTINED PLAN FOR {name} ===")
            print(f"Summary    : {report.drift_summary}")
            print(f"Risk Level : {report.risk_level} (Confidence: {report.confidence_score})")
            print("Restored Executable Commands:")
            for cmd in executable_commands:
                print(f"  > {cmd}")

            expected_token = f"APPROVE {name}"
            approval = input(f"\n[GUARDRAIL] Type '{expected_token}' to remediate {name} (anything else skips): ").strip()
            if approval == expected_token:
                action_result = remediate_and_verify(device_map[name], baseline_bundle, executable_commands)
            else:
                print(f"[SKIPPED] [{name}] No changes pushed.")
                action_result = "QUARANTINED / SKIPPED BY OPERATOR"

            audit_records.append({
                "device": name,
                "status": "DRIFTED",
                "risk_level": report.risk_level,
                "confidence": f"{report.confidence_score:.2f}",
                "redacted_count": len(token_map),
                "summary": report.drift_summary,
                "commands": executable_commands,
                "action_result": action_result,
            })

        report_file = write_markdown_report(audit_records, timestamp_str)
        print(f"\n[REPORT GENERATED] Client deliverable saved -> {report_file}")

if __name__ == "__main__":
    main()
