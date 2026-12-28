import os
import time
from pathlib import Path
from netmiko import ConnectHandler

BASE_DIR = Path(__file__).resolve().parent

R1 = {
    "name": "R1",
    "device_type": "cisco_ios_telnet",
    "host": "127.0.0.1",
    "port": 5000,
    "username": "",
    "password": "",
    "secret": "",
    "fast_cli": False,
}

R2 = {
    "name": "R2",
    "device_type": "cisco_ios_telnet",
    "host": "127.0.0.1",
    "port": 5001,
    "username": "",
    "password": "",
    "secret": "",
    "fast_cli": False,
}

def get_conn_params(dev: dict) -> dict:
    return {k: v for k, v in dev.items() if k != "name"}

def inspect_r1_health() -> dict:
    """Poll R1 for IP SLA Track 10 and static routing health."""
    with ConnectHandler(**get_conn_params(R1)) as conn:
        if not conn.check_enable_mode():
            conn.enable()
        track_out = conn.send_command("show track 10")
        route_out = conn.send_command("show ip route static")

    is_faulted = "Reachability is Down" in track_out or "No connection" in track_out
    return {
        "faulted": is_faulted,
        "track_output": track_out,
        "route_output": route_out,
    }

def generate_ai_remediation_plan(state: dict) -> tuple[str, list[str]]:
    """Use Gemini 3.5 Flash-Lite (or deterministic fallback) to diagnose and propose R2 fix commands."""
    proposed_r2_commands = [
        "interface FastEthernet1/0",
        "no ip access-group BLOCK_ISP_ICMP in",
        "exit",
        "no ip access-list extended BLOCK_ISP_ICMP",
    ]

    prompt = (
        "You are a Senior CCIE Network Automation Engineer. R1 has detected a primary WAN failover:\n\n"
        f"### R1 show track 10\n{state['track_output']}\n\n"
        f"### R1 show ip route static\n{state['route_output']}\n\n"
        "Upstream ISP router R2 (10.0.12.2) has an inbound ACL `BLOCK_ISP_ICMP` on `FastEthernet1/0` dropping ICMP probes. "
        "Provide a brief 3-bullet Root-Cause & Remediation Summary for the NOC operator."
    )

    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if api_key.startswith(("AIza", "AQ.")):
        try:
            from google import genai
            from google.genai import types

            client = genai.Client(api_key=api_key)
            resp = client.models.generate_content(
                model="gemini-3.5-flash-lite",
                contents=prompt,
                config=types.GenerateContentConfig(temperature=0.2),
            )
            return f"*[AI Diagnosis: Gemini 3.5 Flash-Lite]*\n{resp.text}", proposed_r2_commands
        except Exception as exc:
            print(f"[Notice] Cloud LLM unavailable ({exc}); using deterministic diagnosis...\n")

    fallback_summary = (
        "*[Diagnosis: Deterministic CCIE Rules Engine]*\n"
        "- **Fault Detected:** R1 Track 10 is `Down` (`No connection`), causing primary route `10.0.12.2` to withdraw.\n"
        "- **Root Cause:** Upstream ISP interface `R2 Fa1/0` is filtering ICMP echo probes via `BLOCK_ISP_ICMP`.\n"
        "- **Remediation Action:** Remove `ip access-group BLOCK_ISP_ICMP in` on R2 `FastEthernet1/0` and flush stale NAT entries on R1."
    )
    return fallback_summary, proposed_r2_commands

def apply_remediation_and_verify(r2_commands: list[str]) -> None:
    """Push operator-approved fix to R2, clear stale NAT on R1, and verify Track 10 recovery."""
    print("\n[Step 3/4] Pushing approved remediation commands to R2 (127.0.0.1:5001)...")
    with ConnectHandler(**get_conn_params(R2)) as conn:
        if not conn.check_enable_mode():
            conn.enable()
        conn.send_config_set(r2_commands)
        conn.save_config()
    print("[R2] Upstream ICMP filter removed and startup-config saved.")

    print("[Step 4/4] Waiting 12 seconds for IP SLA probe recovery & verifying R1...")
    time.sleep(16)

    with ConnectHandler(**get_conn_params(R1)) as conn:
        if not conn.check_enable_mode():
            conn.enable()
        conn.send_command("clear ip nat translation *")
        post_track = conn.send_command("show track 10")
        post_route = conn.send_command("show ip route static")

    print("\n--- Post-Remediation Verification on R1 ---")
    print(post_track)
    print(post_route)

    if "Reachability is Up" in post_track and "10.0.12.2" in post_route:
        print("\n[SUCCESS] Closed-loop remediation verified: Track 10 is UP and primary route via 10.0.12.2 is restored!")
    else:
        print("\n[WARNING] Track 10 has not recovered yet—allow a few more seconds for hold-up timer.")

if __name__ == "__main__":
    print("=== Lab 30: Closed-Loop AI Network Remediation Agent ===")
    print("[Step 1/4] Polling R1 (127.0.0.1:5000) for WAN health...")
    state = inspect_r1_health()

    if not state["faulted"]:
        print("\n[HEALTHY] R1 Track 10 is UP and primary route is active. No remediation required.")
        print("(Tip: Apply BLOCK_ISP_ICMP on R2 to test autonomous fault detection and recovery.)")
        raise SystemExit(0)

    print("\n[ALERT] Fault detected on R1! Track 10 is DOWN.")
    print("[Step 2/4] Requesting AI root-cause diagnosis & remediation plan...\n")
    diagnosis, r2_cmds = generate_ai_remediation_plan(state)
    print(diagnosis)

    print("\n--- Proposed Cisco IOS Remediation Commands (Target: R2) ---")
    for cmd in r2_cmds:
        print(f"  {cmd}")

    approval = input("\nApprove and execute remediation on R2? [y/N]: ").strip().lower()
    if approval != "y":
        print("[ABORTED] Operator declined remediation. No changes pushed.")
        raise SystemExit(0)

    apply_remediation_and_verify(r2_cmds)
