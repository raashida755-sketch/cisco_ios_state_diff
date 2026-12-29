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

# 1. Pydantic Data Contract
class RemediationReport(BaseModel):
    device_name: str = Field(description="Hostname or inventory name of the affected router.")
    drift_summary: str = Field(description="Concise summary of sanitized configuration or state drift.")
    risk_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    rollback_commands: List[str] = Field(
        description="Exact Cisco IOS global configuration commands using the exact sanitized placeholders (e.g., [IP_1]). Do NOT include 'configure terminal' or 'end'."
    )
    confidence_score: float = Field(ge=0.0, le=1.0)

LAB_DIR = os.path.join("labs", "lab-10-unified-cli-orchestrator")
DEFAULT_INVENTORY = os.path.join(LAB_DIR, "inventory.yaml")
BASELINE_DIR = os.path.join(LAB_DIR, "baselines")
REPORT_DIR = os.path.join(LAB_DIR, "reports")
MODEL_CHAIN = ["gemini-3.5-flash-lite", "gemini-2.5-flash"]

# Deterministic Catastrophic Command Blocklist (Hard Safety Layer)
BLOCKED_PATTERNS = [
    r"\breload\b",
    r"\berase\b",
    r"\bformat\b",
    r"\bdelete\b",
    r"\bno\s+router\s+(?:bgp|ospf|eigrp)\b",
    r"\bno\s+ip\s+routing\b",
]

def validate_rollback_safety(commands: List[str]) -> Tuple[bool, str]:
    """Blocks catastrophic IOS commands even if an operator types APPROVE."""
    for cmd in commands:
        for pattern in BLOCKED_PATTERNS:
            if re.search(pattern, cmd, flags=re.IGNORECASE):
                return False, f"Blocked dangerous command '{cmd}' (matched safety rule '{pattern}')"
    return True, "OK"

# 2. Reversible Client Data Sanitizer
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

def load_inventory(path: str, target_device: str | None = None) -> List[Dict[str, Any]]:
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    devices = data.get("devices", [])
    if target_device:
        devices = [d for d in devices if d["name"].lower() == target_device.lower()]
    return devices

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
                print(f"[{device_name}] Querying {model_name} (attempt {attempt}/2)...")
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
            return "APPROVED & AUTO-VERIFIED"
        print(f"[WARNING] [{name}] Residual drift remains:\n{post_diff}")
        return "APPROVED (RESIDUAL DRIFT)"

def write_markdown_report(audit_records: List[Dict[str, Any]], timestamp_str: str, mode: str) -> str:
    os.makedirs(REPORT_DIR, exist_ok=True)
    safe_ts = timestamp_str.replace(":", "-").replace(" ", "_")
    report_path = os.path.join(REPORT_DIR, f"netguard_{mode}_{safe_ts}.md")
    fence = chr(96) * 3

    total = len(audit_records)
    drifted = sum(1 for r in audit_records if r["status"] != "CLEAN")

    lines = [
        "# NetGuard AI — Cisco IOS Audit & Remediation Report",
        "",
        f"- **Execution Timestamp:** {timestamp_str}",
        f"- **Operating Mode:** `{mode.upper()}`",
        "- **Lead Engineer:** Raashid Ahmad",
        f"- **Devices Audited:** {total} ({total - drifted} Clean, {drifted} Drifted)",
        "- **Privacy Guardrail:** Reversible IP/ASN/Hash Sanitization Enabled",
        "",
        "## Fleet Triage Dashboard",
        "",
        "| Device | Status | Risk | Confidence | Redacted Tokens | Disposition |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]

    for rec in audit_records:
        lines.append(
            f"| **{rec['device']}** | {rec['status']} | {rec['risk_level']} | {rec['confidence']} | {rec.get('redacted_count', 0)} | {rec['action_result']} |"
        )

    lines.extend(["", "## Detailed Findings & Rollback Runbook", ""])
    for rec in audit_records:
        lines.append(f"### Device: `{rec['device']}`")
        if rec["status"] == "CLEAN":
            lines.append("- **Result:** Clean match against baseline (`0` LLM tokens spent).\n")
            continue
        lines.append(f"- **Risk Level:** `{rec['risk_level']}` (Confidence: `{rec['confidence']}`)")
        lines.append(f"- **Summary (Sanitized):** {rec['summary']}")
        lines.append(f"- **Disposition:** **{rec['action_result']}**")
        lines.append("- **Rollback Commands:**")
        lines.append(f"{fence}ios")
        for cmd in rec["commands"]:
            lines.append(cmd)
        lines.append(fence + "\n")

    with open(report_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return report_path

def print_dashboard(audit_records: List[Dict[str, Any]], mode: str) -> None:
    print("\n" + "=" * 78)
    print(f" NETGUARD AI TRIAGE DASHBOARD  |  MODE: {mode.upper()}")
    print("=" * 78)
    print(f"{'DEVICE':<10} {'STATUS':<10} {'RISK':<10} {'CONF':<8} {'DISPOSITION'}")
    print("-" * 78)
    for rec in audit_records:
        print(
            f"{rec['device']:<10} {rec['status']:<10} {rec['risk_level']:<10} {rec['confidence']:<8} {rec['action_result']}"
        )
    print("=" * 78)

def main():
    parser = argparse.ArgumentParser(description="Lab 10: NetGuard AI Unified Production CLI Orchestrator")
    parser.add_argument(
        "--mode",
        required=True,
        choices=["baseline", "dry-run", "remediate"],
        help="baseline: capture snapshots | dry-run: read-only audit & report | remediate: HITL push & auto-verify",
    )
    parser.add_argument("--inventory", default=DEFAULT_INVENTORY, help="Path to YAML device inventory")
    parser.add_argument("--device", default=None, help="Optional single device hostname filter (e.g., R2)")
    args = parser.parse_args()

    os.makedirs(BASELINE_DIR, exist_ok=True)
    devices = load_inventory(args.inventory, args.device)
    if not devices:
        print("[!] No matching devices found in inventory.")
        return

    device_map = {d["name"]: d for d in devices}
    print(f"[*] NetGuard CLI [{args.mode.upper()}] -> Target Fleet: {', '.join(device_map.keys())}")

    results = {}
    with ThreadPoolExecutor(max_workers=len(devices)) as executor:
        futures = {executor.submit(collect_device_telemetry, dev): dev["name"] for dev in devices}
        for future in as_completed(futures):
            name, bundle, err = future.result()
            if err:
                print(f"[ERROR] [{name}] Connection failed: {err}")
            else:
                results[name] = bundle
                print(f"[+] [{name}] Telemetry collected.")

    if args.mode == "baseline":
        for name, bundle in results.items():
            out_path = os.path.join(BASELINE_DIR, f"{name}.json")
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(bundle, f, indent=2)
            print(f"[+] Golden baseline saved -> {out_path}")
        return

    timestamp_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    audit_records: List[Dict[str, Any]] = []

    for name in sorted(results.keys()):
        baseline_path = os.path.join(BASELINE_DIR, f"{name}.json")
        if not os.path.exists(baseline_path):
            print(f"[!] [{name}] Baseline missing ({baseline_path}). Run --mode baseline first.")
            continue

        with open(baseline_path, "r", encoding="utf-8") as f:
            baseline_bundle = json.load(f)

        raw_diff = compute_state_diff(name, baseline_bundle, results[name])
        if not raw_diff.strip():
            audit_records.append({
                "device": name,
                "status": "CLEAN",
                "risk_level": "NONE",
                "confidence": "N/A",
                "redacted_count": 0,
                "action_result": "NO ACTION REQUIRED",
            })
            continue

        sanitized_diff, token_map = sanitize_diff(raw_diff)
        report = analyze_sanitized_diff(name, sanitized_diff)
        executable_commands = desanitize_commands(report.rollback_commands, token_map)

        print(f"\n=== QUARANTINED PLAN FOR {name} ({report.risk_level}) ===")
        print(f"Summary : {report.drift_summary}")
        for cmd in executable_commands:
            print(f"  > {cmd}")

        is_safe, safety_msg = validate_rollback_safety(executable_commands)
        if not is_safe:
            print(f"[BLOCKED BY SAFETY POLICY] [{name}] {safety_msg}")
            action_result = f"BLOCKED ({safety_msg})"
        elif args.mode == "dry-run":
            action_result = "DRY-RUN ONLY (READ-ONLY REPORT)"
        else:
            expected_token = f"APPROVE {name}"
            approval = input(f"\n[GUARDRAIL] Type '{expected_token}' to remediate {name}: ").strip()
            if approval == expected_token:
                action_result = remediate_and_verify(device_map[name], baseline_bundle, executable_commands)
            else:
                action_result = "SKIPPED BY OPERATOR"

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

    print_dashboard(audit_records, args.mode)
    report_path = write_markdown_report(audit_records, timestamp_str, args.mode)
    print(f"[+] Client deliverable saved -> {report_path}")

if __name__ == "__main__":
    main()
