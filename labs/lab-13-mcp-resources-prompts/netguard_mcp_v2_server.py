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
    BLOCKED_PATTERNS,
    load_inventory,
    collect_device_telemetry,
    compute_state_diff,
    sanitize_diff,
    desanitize_commands,
    analyze_sanitized_diff,
    validate_rollback_safety,
)

mcp = MCPServer("NetGuard-Cisco-IOS-Auditor-v2")


# ===========================================================================
# 1. MCP RESOURCES (Read-Only Structured Context & Sanitized Baselines)
# ===========================================================================
@mcp.resource("netguard://policy/guardrails")
def get_guardrail_policy() -> str:
    """Expose NetGuard's deterministic safety blocklist and HITL execution rules as an MCP Resource."""
    policy = {
        "architecture": "Read-Only MCP Telemetry & Quarantined Remediation",
        "privacy_guardrail": "All IPv4 addresses, BGP ASNs, and IOS secret hashes are scrubbed locally before LLM inspection.",
        "catastrophic_command_blocklist": BLOCKED_PATTERNS,
        "hitl_requirement": "Configuration writes are blocked over MCP. Operators must execute '--mode remediate' locally and type 'APPROVE <DEVICE>'.",
    }
    return json.dumps(policy, indent=2)


@mcp.resource("baseline://{device_name}")
def get_sanitized_device_baseline(device_name: str) -> str:
    """
    Expose a router's golden baseline JSON as an addressable MCP Resource URI (e.g., baseline://R1),
    scrubbing all sensitive IPs, ASNs, and secret hashes locally before returning.
    """
    devices = load_inventory(DEFAULT_INVENTORY, target_device=device_name)
    if not devices:
        return json.dumps({"error": f"Device '{device_name}' not found in inventory."})

    canonical_name = devices[0]["name"]
    baseline_path = os.path.join(BASELINE_DIR, f"{canonical_name}.json")
    if not os.path.exists(baseline_path):
        return json.dumps(
            {"error": f"No golden baseline found for {canonical_name}. Run '--mode baseline' first."}
        )

    with open(baseline_path, "r", encoding="utf-8") as f:
        raw_baseline = f.read()

    sanitized_baseline, token_map = sanitize_diff(raw_baseline)
    return json.dumps(
        {
            "device": canonical_name,
            "redacted_tokens": len(token_map),
            "sanitized_baseline": json.loads(sanitized_baseline),
        },
        indent=2,
    )


# ===========================================================================
# 2. MCP PROMPTS (Reusable NOC Triage & Audit Workflow Templates)
# ===========================================================================
@mcp.prompt()
def noc_fleet_drift_audit(priority_focus: str = "routing and security") -> str:
    """Standardized NOC runbook prompt instructing an AI agent how to audit the Cisco IOS fleet safely."""
    return (
        f"You are a Senior AI-Augmented Network Architect conducting a scheduled fleet audit "
        f"with a focus on {priority_focus}.\n\n"
        "Follow this exact deterministic runbook:\n"
        "1. Read the 'netguard://policy/guardrails' resource first to confirm active blocklist rules.\n"
        "2. Call 'list_inventory_devices' to enumerate all managed Cisco IOS routers.\n"
        "3. Call 'inspect_device_drift' for every router in the inventory.\n"
        "4. For any router reporting status 'DRIFTED', optionally inspect 'baseline://<DEVICE>' for "
        "reference context and call 'generate_quarantined_remediation_plan'.\n"
        "5. Summarize findings in a concise NOC Incident Table (Device, Status, Risk Level, "
        "Quarantined Rollback Commands, and the exact local CLI HITL approval command)."
    )


@mcp.prompt()
def single_router_incident_triage(device_name: str, ticket_id: str = "INC-0001") -> str:
    """Targeted single-router incident triage prompt template bound to a ticket ID."""
    return (
        f"Investigate incident {ticket_id} on Cisco IOS router '{device_name}'.\n"
        f"1. Run 'inspect_device_drift' for '{device_name}'.\n"
        f"2. If drift is present, run 'generate_quarantined_remediation_plan' for '{device_name}'.\n"
        f"3. Present the root cause, risk score, quarantined IOS commands, and local HITL command "
        f"formatted for pasting into ticket {ticket_id}."
    )


# ===========================================================================
# 3. MCP TOOLS (Guarded Read-Only Actions with stderr Stream Isolation)
# ===========================================================================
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
    """Collect live read-only Cisco IOS telemetry and return an ANONYMIZED diff against golden baseline."""
    with contextlib.redirect_stdout(sys.stderr):
        devices = load_inventory(DEFAULT_INVENTORY, target_device=device_name)
        if not devices:
            return {"error": f"Device '{device_name}' not found in inventory."}

        baseline_path = os.path.join(BASELINE_DIR, f"{devices[0]['name']}.json")
        if not os.path.exists(baseline_path):
            return {"error": f"Missing golden baseline for {device_name}. Run '--mode baseline' first."}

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
    """Generate and validate a quarantined rollback plan without pushing config changes over MCP."""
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
    mcp.run(transport="stdio")
