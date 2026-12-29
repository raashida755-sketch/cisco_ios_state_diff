import os
import time
import json
import yaml
import difflib
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Literal, Dict, Any
from pydantic import BaseModel, Field
from netmiko import ConnectHandler
from google import genai
from google.genai import types
from google.genai.errors import ServerError

# 1. Pydantic Data Contract
class RemediationReport(BaseModel):
    device_name: str = Field(description="Hostname or inventory name of the affected router.")
    drift_summary: str = Field(description="Concise summary of configuration or state drift detected.")
    risk_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    rollback_commands: List[str] = Field(
        description="Exact Cisco IOS global configuration commands to revert the drift. Do NOT include 'configure terminal' or 'end'."
    )
    confidence_score: float = Field(ge=0.0, le=1.0)

INVENTORY_FILE = os.path.join("labs", "lab-07-multi-device-inventory", "inventory.yaml")
BASELINE_DIR = os.path.join("labs", "lab-07-multi-device-inventory", "baselines")
MODEL_CHAIN = ["gemini-3.5-flash-lite", "gemini-2.5-flash"]

def load_inventory(path: str) -> List[Dict[str, Any]]:
    """Loads target network devices from YAML inventory."""
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    return data.get("devices", [])

def collect_device_telemetry(device: Dict[str, Any]) -> tuple[str, dict | None, str | None]:
    """Connects to a single router and collects operational & config telemetry."""
    name = device["name"]
    conn_params = {k: v for k, v in device.items() if k != "name"}
    commands = [
        "show ip interface brief",
        "show ip route",
        "show running-config"
    ]
    try:
        with ConnectHandler(**conn_params) as conn:
            conn.enable()
            bundle = {cmd: conn.send_command(cmd) for cmd in commands}
        return name, bundle, None
    except Exception as exc:
        return name, None, str(exc)

def compute_state_diff(device_name: str, baseline: dict, current: dict) -> str:
    """Computes unified diff between per-device baseline and current telemetry."""
    baseline_lines = json.dumps(baseline, indent=2).splitlines()
    current_lines = json.dumps(current, indent=2).splitlines()
    diff = difflib.unified_diff(
        baseline_lines,
        current_lines,
        fromfile=f"{device_name}_baseline.json",
        tofile=f"{device_name}_current.json",
        lineterm=""
    )
    return "\n".join(diff)

def analyze_drift_with_gemini(device_name: str, diff_text: str) -> RemediationReport:
    """Uses Gemini structured outputs with 503 retry and model fallback."""
    client = genai.Client(api_key=os.environ.get("GEMINI_API_KEY"))
    prompt = f"""
    You are a Senior Cisco Network Automation Engineer.
    Analyze the unified diff for router '{device_name}' between its golden baseline and current state.
    Identify unauthorized configuration or state drift and output exact Cisco IOS configuration
    commands to restore the baseline state.

    UNIFIED DIFF ({device_name}):
    {diff_text}
    """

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
                print(f"[{device_name}] Transient server error ({e}). Retrying in 3s...")
                time.sleep(3)
        print(f"[{device_name}] Switching fallback model after {model_name} failed...")

    raise RuntimeError(f"[{device_name}] All Gemini models failed: {last_error}")

def remediate_and_verify(device: Dict[str, Any], baseline_data: dict, report: RemediationReport) -> None:
    """Pushes HITL-approved commands to the specific router and verifies zero residual drift."""
    name = device["name"]
    conn_params = {k: v for k, v in device.items() if k != "name"}

    with ConnectHandler(**conn_params) as conn:
        conn.enable()
        print(f"\n[{name}] Pushing approved rollback commands via send_config_set()...")
        output = conn.send_config_set(report.rollback_commands)
        print(output)

        print(f"[{name}] Re-verifying state against baseline...")
        post_bundle = {
            cmd: conn.send_command(cmd)
            for cmd in ["show ip interface brief", "show ip route", "show running-config"]
        }
        post_diff = compute_state_diff(name, baseline_data, post_bundle)
        if not post_diff.strip():
            print(f"[SUCCESS] [{name}] AUTO-VERIFY PASSED: NO DRIFT DETECTED.")
        else:
            print(f"[WARNING] [{name}] Residual drift remains:\n{post_diff}")

def main():
    parser = argparse.ArgumentParser(description="Lab 07: Multi-Device Inventory Scaling & HITL Triage")
    parser.add_argument("--baseline", action="store_true", help="Capture golden baselines across all inventory devices")
    parser.add_argument("--audit", action="store_true", help="Audit fleet drift and run per-device HITL remediation")
    args = parser.parse_args()

    if not args.baseline and not args.audit:
        parser.print_help()
        return

    os.makedirs(BASELINE_DIR, exist_ok=True)
    devices = load_inventory(INVENTORY_FILE)
    device_map = {d["name"]: d for d in devices}

    print(f"[*] Loaded {len(devices)} devices from {INVENTORY_FILE}: {', '.join(device_map.keys())}")
    print("[*] Collecting telemetry concurrently using ThreadPoolExecutor...")

    results = {}
    with ThreadPoolExecutor(max_workers=len(devices)) as executor:
        futures = {executor.submit(collect_device_telemetry, dev): dev["name"] for dev in devices}
        for future in as_completed(futures):
            name, bundle, err = future.result()
            if err:
                print(f"[ERROR] [{name}] Telemetry collection failed: {err}")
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
        for name, current_bundle in results.items():
            baseline_path = os.path.join(BASELINE_DIR, f"{name}.json")
            if not os.path.exists(baseline_path):
                print(f"[!] [{name}] Missing baseline ({baseline_path}). Run --baseline first.")
                continue

            with open(baseline_path, "r", encoding="utf-8") as f:
                baseline_bundle = json.load(f)

            diff_text = compute_state_diff(name, baseline_bundle, current_bundle)
            if not diff_text.strip():
                print(f"[OK] [{name}] NO DRIFT DETECTED (0 tokens spent).")
                continue

            print(f"\n[!] [{name}] DRIFT DETECTED:\n{diff_text}")
            report = analyze_drift_with_gemini(name, diff_text)

            print(f"\n=== QUARANTINED PLAN FOR {name} ===")
            print(f"Summary    : {report.drift_summary}")
            print(f"Risk Level : {report.risk_level} (Confidence: {report.confidence_score})")
            print("Proposed Rollback Commands:")
            for cmd in report.rollback_commands:
                print(f"  > {cmd}")

            expected_token = f"APPROVE {name}"
            approval = input(f"\n[GUARDRAIL] Type '{expected_token}' to remediate {name} (anything else skips): ").strip()
            if approval == expected_token:
                remediate_and_verify(device_map[name], baseline_bundle, report)
            else:
                print(f"[SKIPPED] [{name}] No changes pushed.")

if __name__ == "__main__":
    main()
