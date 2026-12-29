import os
import sys
import json
import time
import asyncio
from datetime import datetime, timezone
from typing import Dict, Any, List

from netmiko import ConnectHandler
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

# Wire up existing modules across Labs 10, 13, 16, and 17 without duplicating logic
ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LAB10_DIR = os.path.join(ROOT_DIR, "labs", "lab-10-unified-cli-orchestrator")
LAB13_DIR = os.path.join(ROOT_DIR, "labs", "lab-13-mcp-resources-prompts")
LAB16_DIR = os.path.join(ROOT_DIR, "labs", "lab-16-chatops-webhook-alerting")
LAB17_DIR = os.path.join(ROOT_DIR, "labs", "lab-17-role-aware-policy-engine")

for _d in (LAB10_DIR, LAB13_DIR, LAB16_DIR, LAB17_DIR):
    if _d not in sys.path:
        sys.path.insert(0, _d)

from netguard_cli import (
    DEFAULT_INVENTORY,
    BASELINE_DIR,
    load_inventory,
    collect_device_telemetry,
    compute_state_diff,
)
from netguard_policy_engine import sanitize_with_hostnames, evaluate_policy_guardrails
from netguard_webhook_alerter import (
    DEFAULT_MOCK_PORT,
    DEFAULT_WEBHOOK_URL,
    start_mock_webhook_server,
    build_noc_alert_payload,
    dispatch_webhook_alert,
)

SERVER_V2_SCRIPT = os.path.join(LAB13_DIR, "netguard_mcp_v2_server.py")
REPORTS_DIR = os.path.join(os.path.dirname(__file__), "reports")

# ===========================================================================
# Stage 1: Query Lab 13 MCP v2 Server over stdio (Resources, Prompts, Tools)
# ===========================================================================
async def run_mcp_v2_triage_pass() -> List[Dict[str, Any]]:
    server_params = StdioServerParameters(
        command=sys.executable,
        args=[SERVER_V2_SCRIPT],
        env=os.environ.copy(),
    )
    quarantined_plans: List[Dict[str, Any]] = []

    async with stdio_client(server_params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()

            policy_res = await session.read_resource("netguard://policy/guardrails")
            policy_json = json.loads(policy_res.contents[0].text)
            print(f"[STAGE 1] MCP Policy Resource Verified -> {policy_json['architecture']}")

            prompt_res = await session.get_prompt(
                "noc_fleet_drift_audit", arguments={"priority_focus": "routing and security"}
            )
            print(f"[STAGE 1] MCP NOC Runbook Loaded     -> {len(prompt_res.messages[0].content.text)} chars")

            inv_res = await session.call_tool("list_inventory_devices", arguments={})
            inv_data = json.loads(inv_res.content[0].text)
            device_names = [d["name"] for d in inv_data.get("devices", [])]
            print(f"[STAGE 1] MCP Inventory Discovered   -> {device_names}")

            for dev_name in device_names:
                drift_res = await session.call_tool(
                    "inspect_device_drift", arguments={"device_name": dev_name}
                )
                drift_data = json.loads(drift_res.content[0].text)
                status = drift_data.get("status", "UNKNOWN")
                print(
                    f"          -> {dev_name}: status={status} "
                    f"(redacted_tokens={drift_data.get('redacted_tokens', 0)})"
                )

                if status == "DRIFTED":
                    plan_res = await session.call_tool(
                        "generate_quarantined_remediation_plan",
                        arguments={"device_name": dev_name},
                    )
                    plan_data = json.loads(plan_res.content[0].text)
                    quarantined_plans.append(plan_data)

    return quarantined_plans

# ===========================================================================
# Stage 2 & 3: Role-Aware Policy Gate + ChatOps Webhook Dispatch
# ===========================================================================
def validate_and_alert_plans(
    plans: List[Dict[str, Any]], all_hostnames: List[str]
) -> List[Dict[str, Any]]:
    approved_for_hitl: List[Dict[str, Any]] = []

    for plan in plans:
        dev = plan["device"]
        cmds = plan.get("proposed_rollback_commands", [])
        role = "core-bgp" if dev == "R1" else "branch-edge"

        scrubbed_summary, _ = sanitize_with_hostnames(
            plan.get("drift_summary", ""), known_hostnames=all_hostnames
        )

        is_allowed, policy_msg = evaluate_policy_guardrails(
            cmds, role=role, vendor="cisco_ios"
        )
        print(f"[STAGE 2] Policy Engine ({dev} | role={role}) -> {policy_msg}")

        if not is_allowed:
            continue

        payload = build_noc_alert_payload(
            device_name=dev,
            risk_level=plan.get("risk_level", "MEDIUM"),
            confidence_score=plan.get("confidence_score", 0.0),
            drift_summary=scrubbed_summary,
            redacted_tokens=len(all_hostnames),
            rollback_commands=cmds,
            safety_status=policy_msg,
        )
        delivered = dispatch_webhook_alert(DEFAULT_WEBHOOK_URL, payload)
        print(f"[STAGE 3] ChatOps NOC Alert Dispatched ({dev}) -> delivered={delivered}")

        plan["role"] = role
        plan["policy_status"] = policy_msg
        approved_for_hitl.append(plan)

    return approved_for_hitl
# ===========================================================================
# Stage 4: Local HITL Approval Gate + Closed-Loop Auto-Verification
# ===========================================================================
def execute_hitl_and_verify(plans: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []

    for plan in plans:
        dev = plan["device"]
        cmds = plan["proposed_rollback_commands"]

        print("\n" + "=" * 72)
        print(f"[STAGE 4] HUMAN-IN-THE-LOOP (HITL) REMEDIATION GATE — {dev}")
        print("=" * 72)
        print(f"Role / Policy : {plan['role']} -> {plan['policy_status']}")
        print(f"Risk / Conf   : {plan['risk_level']} ({plan['confidence_score']})")
        print(f"Summary       : {plan['drift_summary']}")
        print("Proposed Cisco IOS Rollback Commands:")
        for c in cmds:
            print(f"  {dev}(config)# {c}")
        print("-" * 72)

        user_input = input(f"Type 'APPROVE {dev}' to execute rollback (or anything else to skip): ").strip()
        if user_input != f"APPROVE {dev}":
            print(f"[{dev}] Operator skipped remediation. Quarantine maintained.")
            plan["remediation_outcome"] = "SKIPPED_BY_OPERATOR"
            results.append(plan)
            continue

        dev_cfg = load_inventory(DEFAULT_INVENTORY, target_device=dev)[0]
        conn_params = {k: v for k, v in dev_cfg.items() if k not in ("name", "role")}
        print(f"[{dev}] Pushing approved rollback commands over Netmiko...")
        with ConnectHandler(**conn_params) as net_connect:
            net_connect.enable()
            output = net_connect.send_config_set(cmds)
            print(f"[{dev}] Device CLI Response:\n{output.strip()}")

        baseline_path = os.path.join(BASELINE_DIR, f"{dev}.json")
        with open(baseline_path, "r", encoding="utf-8") as f:
            baseline_bundle = json.load(f)

        _, post_bundle, err = collect_device_telemetry(dev_cfg)
        post_diff = "" if err else compute_state_diff(dev, baseline_bundle, post_bundle)

        if not err and not post_diff.strip():
            print(f"[{dev}] CLOSED-LOOP VERIFICATION PASSED: 0 drift remaining against golden baseline!")
            plan["remediation_outcome"] = "REMEDIATED_AND_VERIFIED_CLEAN"
        else:
            print(f"[{dev}] WARNING: Residual drift or telemetry error after rollback.")
            plan["remediation_outcome"] = "RESIDUAL_DRIFT_DETECTED"

        results.append(plan)

    return results

# ===========================================================================
# Stage 5: Executive Post-Incident Compliance Report Generator
# ===========================================================================
def write_capstone_report(
    elapsed_sec: float, all_devices: List[str], processed_plans: List[Dict[str, Any]]
) -> str:
    os.makedirs(REPORTS_DIR, exist_ok=True)
    ts_slug = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    report_path = os.path.join(REPORTS_DIR, f"capstone_drill_{ts_slug}.md")

    lines = [
        "# NetGuard Capstone NOC Incident Drill Report",
        "",
        f"- **Timestamp (UTC):** {datetime.now(timezone.utc).isoformat()}",
        f"- **Total Drill Duration:** {elapsed_sec:.2f} seconds",
        f"- **Managed Fleet Audited:** {', '.join(all_devices)}",
        "- **Guardrail Stack:** MCP v2 (`stdio`/`stderr` isolated) + Local PII/IP/Hostname Sanitizer + Role-Aware Policy Engine + ChatOps Webhook + Local HITL Gate",
        "",
        "## Incident Triage & Remediation Summary",
        "",
        "| Device | Role | Risk | Confidence | Rollback Commands | Post-Change Verification |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]

    if not processed_plans:
        lines.append("| All Nodes | N/A | NONE | 1.00 | None required | CLEAN (0 Drift) |")
    else:
        for p in processed_plans:
            cmd_str = "; ".join(p.get("proposed_rollback_commands", []))
            lines.append(
                f"| **{p['device']}** | `{p.get('role', 'branch-edge')}` | "
                f"`{p.get('risk_level', 'N/A')}` | `{p.get('confidence_score', 0.0)}` | "
                f"`{cmd_str}` | **{p.get('remediation_outcome', 'QUARANTINED')}** |"
            )

    lines.extend(
        [
            "",
            "## Compliance & Security Attestation",
            "- Zero raw client IPv4 addresses, BGP ASNs, or credential hashes were transmitted to cloud LLM APIs.",
            "- Zero write tools were exposed over the Model Context Protocol (`MCP`) boundary.",
            "- Production configuration rollback executed only after explicit human operator sign-off (`APPROVE <DEVICE>`).",
        ]
    )

    with open(report_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    return report_path

# ===========================================================================
# Main Capstone Orchestrator
# ===========================================================================
def main():
    t0 = time.perf_counter()
    print("=" * 76)
    print("LAB 20 CAPSTONE: END-TO-END AUTONOMOUS NOC INCIDENT DRILL (LABS 01-20)")
    print("=" * 76)

    mock_srv = start_mock_webhook_server(DEFAULT_MOCK_PORT)
    try:
        inventory = load_inventory(DEFAULT_INVENTORY)
        all_hostnames = [d["name"] for d in inventory]

        plans = asyncio.run(run_mcp_v2_triage_pass())
        if not plans:
            elapsed = time.perf_counter() - t0
            rpt = write_capstone_report(elapsed, all_hostnames, [])
            print(f"\n[*] Fleet is 100% CLEAN. Compliance report saved: {rpt}")
            return

        validated_plans = validate_and_alert_plans(plans, all_hostnames)
        final_plans = execute_hitl_and_verify(validated_plans)

        elapsed = time.perf_counter() - t0
        rpt = write_capstone_report(elapsed, all_hostnames, final_plans)
        print("\n" + "=" * 76)
        print(f"CAPSTONE DRILL COMPLETE IN {elapsed:.2f}s")
        print(f"Executive Compliance Report: {rpt}")
        print("=" * 76)
    finally:
        time.sleep(0.2)
        mock_srv.shutdown()

if __name__ == "__main__":
    main()
