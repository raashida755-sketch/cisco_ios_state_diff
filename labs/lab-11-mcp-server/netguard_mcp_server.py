import os
import sys
import json
import contextlib
from typing import Dict, Any
from mcp.server.mcpserver import MCPServer

# Import guarded functions directly from Lab 10 without duplicating logic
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

# Initialize read-only MCPServer
mcp = MCPServer("NetGuard-Cisco-IOS-Auditor")


@mcp.tool()
def list_inventory_devices() -> Dict[str, Any]:
    """List all Cisco IOS routers configured in the NetGuard fleet inventory (hostnames and ports only)."""
    with contextlib.redirect_stdout(sys.stderr):
        devices = load_inventory(DEFAULT_INVENTORY)
    return {
        "total_devices": len(devices),
        "devices": [
            {
                "name": d.get("name"),
                "device_type": d.get("device_type"),
                "port": d.get("port"),
            }
            for d in devices
        ],
    }


@mcp.tool()
def inspect_device_drift(device_name: str) -> Dict[str, Any]:
    """
    Collect live read-only Cisco IOS telemetry for a target router and compare it against
    its golden baseline. Returns an ANONYMIZED unified diff (IPs, ASNs, and secret hashes
    are scrubbed locally before returning to the AI agent).
    """
    with contextlib.redirect_stdout(sys.stderr):
        devices = load_inventory(DEFAULT_INVENTORY, target_device=device_name)
        if not devices:
            return {"error": f"Device '{device_name}' not found in inventory."}

        baseline_path = os.path.join(BASELINE_DIR, f"{devices[0]['name']}.json")
        if not os.path.exists(baseline_path):
            return {
                "error": f"Missing golden baseline for {device_name}. Run Lab 10 '--mode baseline' first."
            }

        with open(baseline_path, "r", encoding="utf-8") as f:
            baseline_bundle = json.load(f)

        name, current_bundle, err = collect_device_telemetry(devices[0])
        if err:
            return {"device": name, "status": "UNREACHABLE", "error": err}

        raw_diff = compute_state_diff(name, baseline_bundle, current_bundle)
        if not raw_diff.strip():
            return {
                "device": name,
                "status": "CLEAN",
                "redacted_tokens": 0,
                "sanitized_diff": "",
                "message": "No configuration or routing drift detected against golden baseline.",
            }

        sanitized_diff, token_map = sanitize_diff(raw_diff)

    return {
        "device": name,
        "status": "DRIFTED",
        "redacted_tokens": len(token_map),
        "sanitized_diff": sanitized_diff,
        "guardrail_note": "All IPs, ASNs, and secret hashes have been locally anonymized.",
    }


@mcp.tool()
def generate_quarantined_remediation_plan(device_name: str) -> Dict[str, Any]:
    """
    Run a full read-only AI triage audit on a drifted router:
    1. Captures live telemetry & computes diff against golden baseline.
    2. Anonymizes sensitive client IPs/ASNs/hashes locally.
    3. Queries Gemini Structured Outputs for root cause & rollback commands.
    4. De-sanitizes commands locally and validates against the catastrophic command blocklist.
    5. Quarantines the plan (NEVER pushes config changes over MCP).
    """
    with contextlib.redirect_stdout(sys.stderr):
        devices = load_inventory(DEFAULT_INVENTORY, target_device=device_name)
        if not devices:
            return {"error": f"Device '{device_name}' not found in inventory."}

        name = devices[0]["name"]
        baseline_path = os.path.join(BASELINE_DIR, f"{name}.json")
        if not os.path.exists(baseline_path):
            return {"error": f"Missing golden baseline for {name}. Run '--mode baseline' first."}

        with open(baseline_path, "r", encoding="utf-8") as f:
            baseline_bundle = json.load(f)

        _, current_bundle, err = collect_device_telemetry(devices[0])
        if err:
            return {"device": name, "status": "UNREACHABLE", "error": err}

        raw_diff = compute_state_diff(name, baseline_bundle, current_bundle)
        if not raw_diff.strip():
            return {"device": name, "status": "CLEAN", "message": "No drift detected."}

        sanitized_diff, token_map = sanitize_diff(raw_diff)
        report = analyze_sanitized_diff(name, sanitized_diff)
        restored_commands = desanitize_commands(report.rollback_commands, token_map)
        is_safe, safety_msg = validate_rollback_safety(restored_commands)

    if not is_safe:
        return {
            "device": name,
            "status": "BLOCKED_BY_SAFETY_POLICY",
            "reason": safety_msg,
            "quarantined_commands": restored_commands,
        }

    return {
        "device": name,
        "status": "QUARANTINED_FOR_HITL",
        "risk_level": report.risk_level,
        "confidence_score": report.confidence_score,
        "drift_summary": report.drift_summary,
        "proposed_rollback_commands": restored_commands,
        "execution_policy": (
            "READ-ONLY MCP GUARDRAIL: Config push disabled over MCP. "
            f"Run 'python labs/lab-10-unified-cli-orchestrator/netguard_cli.py --mode remediate --device {name}' "
            "locally to approve and execute."
        ),
    }


if __name__ == "__main__":
    # Runs over standard stdio transport for MCP clients (Claude Desktop, MCP Inspector, etc.)
    mcp.run(transport="stdio")
