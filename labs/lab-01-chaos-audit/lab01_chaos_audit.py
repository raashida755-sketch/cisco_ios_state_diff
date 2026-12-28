import json
from netmiko import ConnectHandler, NetmikoTimeoutException, NetmikoAuthenticationException
from google import genai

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
# instead of letting the pipeline die before the LLM ever sees what happened.
def run_gemini_triage(payload: dict) -> str:
    client = genai.Client()  # Automatically reads GEMINI_API_KEY from environment
    prompt = f"""
    You are a Senior Network Architect. Analyze this JSON telemetry snapshot from a Cisco IOS device.
    - If status is 'CONNECTION_FAILED', diagnose the Layer 1-4 transport/access failure based on error_type and list exact GNS3/Cisco checks.
    - If status is 'SUCCESS', check for any down interfaces and summarize health.
    Keep your response concise and actionable.

    TELEMETRY JSON:
    {json.dumps(payload, indent=2)}
    """
    response = client.models.generate_content(
        model="gemini-3.5-flash-lite",
        contents=prompt,
    )
    return response.text

if __name__ == "__main__":
    # Adjust host/port/device_type to match your active GNS3 R1 node (e.g., cisco_ios_telnet on port 5000)
    r1_device = {
        "device_type": "cisco_ios_telnet",
        "host": "127.0.0.1",
        "port": 5000,
        "username": "admin",
        "password": "wrongpassword",
        "secret": "wrongsecret",
        "conn_timeout": 5
    }

    snapshot = safe_collect_telemetry(r1_device, "show ip interface brief")
    print("\n--- CAPTURED TELEMETRY JSON ---")
    print(json.dumps(snapshot, indent=2))

    # AUDIT POINT 3: Save the output log as portfolio proof
    with open("lab01_result.json", "w") as f:
        json.dump(snapshot, f, indent=2)

    print("\n--- GEMINI ARCHITECT TRIAGE ---")
    print(run_gemini_triage(snapshot))
