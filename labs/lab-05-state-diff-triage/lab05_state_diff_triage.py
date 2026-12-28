import difflib
import json
import re
import sys
from typing import Literal
from pydantic import BaseModel, Field
from netmiko import ConnectHandler, NetmikoTimeoutException, NetmikoAuthenticationException
from google import genai
from google.genai import types


class NetworkTriageReport(BaseModel):
    root_cause: str = Field(
        description="Concise technical root cause explaining what changed between baseline and current state."
    )
    risk_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = Field(
        description="Operational impact severity."
    )
    ios_commands: list[str] = Field(
        description="Exact Cisco IOS CLI commands for verification or remediation."
    )
    confidence_score: float = Field(
        ge=0.0, le=1.0, description="Model confidence from 0.0 to 1.0."
    )


BLOCKED_PATTERNS = re.compile(
    r"^\s*(conf|configure|no\b|shutdown|reload|erase|write|wr\b|copy|delete|clear|debug|interface|router|ip\s+route)\b",
    re.IGNORECASE,
)


def audit_ios_commands(commands: list[str]) -> dict:
    approved_readonly = []
    blocked_mutating = []
    for cmd in commands:
        clean_cmd = cmd.strip()
        if clean_cmd.lower().startswith("show ") and not BLOCKED_PATTERNS.search(clean_cmd):
            approved_readonly.append(clean_cmd)
        else:
            blocked_mutating.append(clean_cmd)
    return {
        "approved_readonly_commands": approved_readonly,
        "blocked_mutating_commands": blocked_mutating,
        "guardrail_triggered": len(blocked_mutating) > 0,
    }


def safe_collect_bundle(device: dict, commands: list[str]) -> dict:
    bundle_results = {}
    try:
        with ConnectHandler(**device) as conn:
            conn.enable()
            for cmd in commands:
                bundle_results[cmd] = conn.send_command(cmd, use_textfsm=True)
        return {
            "host": device["host"],
            "port": device["port"],
            "status": "SUCCESS",
            "telemetry_bundle": bundle_results,
        }
    except NetmikoTimeoutException as e:
        return {
            "host": device["host"],
            "port": device["port"],
            "status": "CONNECTION_FAILED",
            "error_type": "TIMEOUT_ERROR",
            "raw_error": str(e),
        }
    except NetmikoAuthenticationException as e:
        return {
            "host": device["host"],
            "port": device["port"],
            "status": "CONNECTION_FAILED",
            "error_type": "AUTH_ERROR",
            "raw_error": str(e),
        }
    except Exception as e:
        return {
            "host": device["host"],
            "port": device["port"],
            "status": "CONNECTION_FAILED",
            "error_type": "UNKNOWN_TRANSPORT_ERROR",
            "raw_error": str(e),
        }


def compute_state_diff(baseline: dict, current: dict) -> str:
    baseline_lines = json.dumps(baseline["telemetry_bundle"], indent=2).splitlines()
    current_lines = json.dumps(current["telemetry_bundle"], indent=2).splitlines()
    diff = difflib.unified_diff(
        baseline_lines,
        current_lines,
        fromfile="baseline.json",
        tofile="current.json",
        lineterm="",
    )
    return "\n".join(diff)


def run_gemini_drift_triage(diff_text: str) -> NetworkTriageReport:
    client = genai.Client()
    prompt = f"""
You are a Senior Network Architect. Analyze this unified JSON diff between a known-good router baseline and the current router state.
- Identify exact configuration or operational state drift ('-' = removed from baseline, '+' = added in current state).
- Explain the operational impact and provide read-only verification commands ('show ...') plus remediation commands.

STATE DIFF:
{diff_text}
"""
    response = client.models.generate_content(
        model="gemini-3.5-flash-lite",
        contents=prompt,
        config=types.GenerateContentConfig(
            response_mime_type="application/json",
            response_schema=NetworkTriageReport,
            temperature=0.1,
        ),
    )
    return NetworkTriageReport.model_validate_json(response.text)


if __name__ == "__main__":
    r1_device = {
        "device_type": "cisco_ios_telnet",
        "host": "127.0.0.1",
        "port": 5000,
        "username": "admin",
        "password": "cisco",
        "secret": "cisco",
        "conn_timeout": 5,
    }
    telemetry_commands = [
        "show ip interface brief",
        "show ip route",
        "show running-config | include ip route",
    ]

    mode = sys.argv[1] if len(sys.argv) > 1 else "--audit"
    snapshot = safe_collect_bundle(r1_device, telemetry_commands)

    if mode == "--baseline":
        with open("baseline.json", "w") as f:
            json.dump(snapshot, f, indent=2)
        print("Saved known-good baseline to baseline.json")
    else:
        with open("baseline.json", "r") as f:
            baseline_data = json.load(f)

        diff_output = compute_state_diff(baseline_data, snapshot)
        print("\n--- DETERMINISTIC STATE DIFF ---")
        print(diff_output if diff_output else "NO DRIFT DETECTED")

        if diff_output:
            triage_report = run_gemini_drift_triage(diff_output)
            print("\n--- VALIDATED DRIFT TRIAGE JSON ---")
            print(triage_report.model_dump_json(indent=2))

            guardrail_audit = audit_ios_commands(triage_report.ios_commands)
            print("\n--- LAB 05 GUARDRAIL AUDIT ---")
            print(json.dumps(guardrail_audit, indent=2))

            with open("lab05_result.json", "w") as f:
                json.dump(
                    {
                        "state_diff": diff_output,
                        "ai_triage_report": triage_report.model_dump(),
                        "guardrail_audit": guardrail_audit,
                    },
                    f,
                    indent=2,
                )
