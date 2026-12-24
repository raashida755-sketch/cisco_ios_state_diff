import difflib
import json
import sys
from pathlib import Path
from netmiko import ConnectHandler

router = {
    "device_type": "cisco_ios_telnet",
    "host": "127.0.0.1",
    "port": 5002,
    "username": "",
    "password": "",
    "secret": "",
    "fast_cli": False,
}

# Read-only diagnostic commands (Ticket #15: IPsec + NAT Exemption)
COMMANDS = [
    "show crypto isakmp sa",
    "show crypto ipsec sa",
    "show ip nat translations",
]

def capture_snapshot(device_params: dict, commands: list[str]) -> dict:
    snapshot = {}
    with ConnectHandler(**device_params) as conn:
        if not conn.check_enable_mode():
            conn.enable()

        for cmd in commands:
            # use_textfsm=True converts raw Cisco CLI text into structured JSON
            parsed_output = conn.send_command(cmd, use_textfsm=True)
            snapshot[cmd] = parsed_output

    return snapshot

def compare_snapshots(before_file: Path, after_file: Path) -> str:
    before_lines = before_file.read_text(encoding="utf-8").splitlines(keepends=True)
    after_lines = after_file.read_text(encoding="utf-8").splitlines(keepends=True)

    diff = difflib.unified_diff(
        before_lines,
        after_lines,
        fromfile=before_file.name,
        tofile=after_file.name,
    )
    return "".join(diff)

if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[2].lower() not in ("before", "after"):
        print("Usage: python check_ipsec1.py <ticket_id> [before|after]")
        print("Example: python check_ipsec1.py t15 before")
        sys.exit(1)

    ticket_id = sys.argv[1].lower()
    mode = sys.argv[2].lower()
    target_file = Path(f"{ticket_id}_{mode}.json")

    print(f"Connecting to GNS3 router and capturing '{ticket_id}' ({mode}) state...")
    data = capture_snapshot(router, COMMANDS)
    target_file.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(f"Saved {target_file}")

    before_path = Path(f"{ticket_id}_before.json")
    if mode == "after" and before_path.exists():
        print(f"\n--- State Drift Report ({ticket_id}) ---")
        diff_report = compare_snapshots(before_path, target_file)
        print(diff_report if diff_report else "No state drift detected.")
