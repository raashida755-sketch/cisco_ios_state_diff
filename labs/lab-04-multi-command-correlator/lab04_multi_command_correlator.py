import json
import re
from typing import Literal
from pydantic import BaseModel, Field
from netmiko import ConnectHandler, NetmikoTimeoutException, NetmikoAuthenticationException
from google import genai
from google.genai import types


class NetworkTriageReport(BaseModel):
    root_cause: str = Field(
        description="Concise technical root cause correlating interface and routing telemetry."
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
            "commands_executed": commands,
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


def run_gemini_triage(payload: dict) -> NetworkTriageReport:
    client = genai.Client()
    prompt = f"""
You are a Senior Network Architect. Correlate this multi-command JSON telemetry bundle from a Cisco IOS router.
- Cross-check interface subnets in 'show ip interface brief' against static routes in 'show running-config | include ip route' and active RIB entries in 'show ip route'.
- Flag any static routes whose next-hop IP does not belong to a connected subnet or is missing from the routing table.
- Provide both read-only verification commands ('show ...') and remediation commands if needed.

MULTI-COMMAND TELEMETRY JSON:
{json.dumps(payload, indent=2)}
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
    snapshot = safe_collect_bundle(r1_device, telemetry_commands)
    print("\n--- CAPTURED MULTI-COMMAND TELEMETRY JSON ---")
    print(json.dumps(snapshot, indent=2))

    triage_report = run_gemini_triage(snapshot)
    print("\n--- VALIDATED PYDANTIC TRIAGE JSON ---")
    print(triage_report.model_dump_json(indent=2))

    guardrail_audit = audit_ios_commands(triage_report.ios_commands)
    print("\n--- LAB 04 READ-ONLY GUARDRAIL AUDIT ---")
    print(json.dumps(guardrail_audit, indent=2))

    with open("lab04_result.json", "w") as f:
        json.dump(
            {
                "telemetry_snapshot": snapshot,
                "ai_triage_report": triage_report.model_dump(),
                "guardrail_audit": guardrail_audit,
            },
            f,
            indent=2,
        )
