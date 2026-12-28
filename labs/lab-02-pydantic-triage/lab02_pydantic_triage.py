import json
from typing import Literal
from pydantic import BaseModel, Field
from netmiko import ConnectHandler, NetmikoTimeoutException, NetmikoAuthenticationException
from google import genai
from google.genai import types


# LAB 02 CONTRACT: Enforce strict schema validation on Gemini's response
class NetworkTriageReport(BaseModel):
    root_cause: str = Field(description="Concise technical root cause based strictly on telemetry.")
    risk_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = Field(description="Operational impact severity.")
    ios_commands: list[str] = Field(description="Exact read-only or remediation Cisco IOS CLI commands.")
    confidence_score: float = Field(ge=0.0, le=1.0, description="Model confidence from 0.0 to 1.0.")


# AUDIT POINT 1: Isolate network connection logic inside its own function
# so a single unreachable router never crashes the entire script.
def safe_collect_telemetry(device: dict, command: str) -> dict:
    try:
        with ConnectHandler(**device) as conn:
            conn.enable()
            parsed_output = conn.send_command(command, use_textfsm=True)
            return {
                "host": device["host"],
                "port": device["port"],
                "status": "SUCCESS",
                "command": command,
                "data": parsed_output
            }
    except NetmikoTimeoutException as e:
        return {
            "host": device["host"],
            "port": device["port"],
            "status": "CONNECTION_FAILED",
            "error_type": "TIMEOUT_ERROR",
            "details": "TCP connection timed out. Check GNS3 node power, IP reachability, or VTY port.",
            "raw_error": str(e)
        }
    except NetmikoAuthenticationException as e:
        return {
            "host": device["host"],
            "port": device["port"],
            "status": "CONNECTION_FAILED",
            "error_type": "AUTH_ERROR",
            "details": "Authentication failed. Check username, password, or AAA/VTY login settings.",
            "raw_error": str(e)
        }
    except Exception as e:
        return {
            "host": device["host"],
            "port": device["port"],
            "status": "CONNECTION_FAILED",
            "error_type": "UNKNOWN_TRANSPORT_ERROR",
            "details": "Unexpected socket or device error.",
            "raw_error": str(e)
        }


# AUDIT POINT 2: Feeding structured JSON (even on failure) gives Gemini exact context
# and forces a deterministic Pydantic JSON output contract.
def run_gemini_triage(payload: dict) -> NetworkTriageReport:
    client = genai.Client()  # Automatically reads GEMINI_API_KEY from environment
    prompt = f"""
You are a Senior Network Architect. Analyze this JSON telemetry snapshot from a Cisco IOS device.
- If status is 'CONNECTION_FAILED', diagnose the Layer 1-4 transport/access failure and list exact GNS3/Cisco checks.
- If status is 'SUCCESS', check for any down interfaces and summarize health.

TELEMETRY JSON:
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
    # Validate and parse strictly against our Pydantic contract
    return NetworkTriageReport.model_validate_json(response.text)


if __name__ == "__main__":
    # Adjust host/port/device_type to match your active GNS3 R1 node (e.g., cisco_ios_telnet on port 5000)
    r1_device = {
        "device_type": "cisco_ios_telnet",
        "host": "127.0.0.1",
        "port": 5000,
        "username": "admin",
        "password": "cisco",
        "secret": "cisco",
        "conn_timeout": 5
    }

    snapshot = safe_collect_telemetry(r1_device, "show ip interface brief")
    print("\n--- CAPTURED TELEMETRY JSON ---")
    print(json.dumps(snapshot, indent=2))

    triage_report = run_gemini_triage(snapshot)
    print("\n--- VALIDATED PYDANTIC TRIAGE JSON ---")
    print(triage_report.model_dump_json(indent=2))

    # AUDIT POINT 3: Save both raw telemetry and validated Pydantic triage as portfolio proof
    full_audit_record = {
        "telemetry_snapshot": snapshot,
        "ai_triage_report": triage_report.model_dump()
    }
    with open("lab02_result.json", "w") as f:
        json.dump(full_audit_record, f, indent=2)
