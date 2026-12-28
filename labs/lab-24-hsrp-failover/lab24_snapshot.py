import difflib
import json
import sys
from netmiko import ConnectHandler

ROUTERS = {
    "R1": {"device_type": "cisco_ios_telnet", "host": "127.0.0.1", "port": 5000},
    "R2": {"device_type": "cisco_ios_telnet", "host": "127.0.0.1", "port": 5001},
}

COMMANDS = [
    "show standby brief",
    "show ip interface brief",
]

def capture_snapshot(filename):
    snapshot = {}
    for name, params in ROUTERS.items():
        print(f"Connecting to {name} on {params['host']}:{params['port']}...")
        with ConnectHandler(**params) as conn:
            conn.enable()
            snapshot[name] = {}
            for cmd in COMMANDS:
                # Parse show standby brief via TextFSM if template exists, fallback to raw text
                output = conn.send_command(cmd, use_textfsm=True)
                snapshot[name][cmd] = output
    with open(filename, "w") as f:
        json.dump(snapshot, f, indent=2)
    print(f"Saved snapshot -> {filename}")

def run_diff(before_file, after_file):
    with open(before_file) as f1, open(after_file) as f2:
        before_lines = json.dumps(json.load(f1), indent=2).splitlines(keepends=True)
        after_lines = json.dumps(json.load(f2), indent=2).splitlines(keepends=True)
    diff = "".join(difflib.unified_diff(before_lines, after_lines, fromfile=before_file, tofile=after_file))
    print("\n=== HSRP STATE DRIFT DIFF ===")
    print(diff if diff else "No state drift detected.")

if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "before"
    if mode == "before":
        capture_snapshot("labs/lab-24-hsrp-failover/t24_before.json")
    elif mode == "after":
        capture_snapshot("labs/lab-24-hsrp-failover/t24_after.json")
        run_diff("labs/lab-24-hsrp-failover/t24_before.json", "labs/lab-24-hsrp-failover/t24_after.json")
