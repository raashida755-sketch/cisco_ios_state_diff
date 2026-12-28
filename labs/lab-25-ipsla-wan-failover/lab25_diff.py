import difflib
import json
import sys
from pathlib import Path
from netmiko import ConnectHandler

R1 = {
    "device_type": "cisco_ios_telnet",
    "host": "127.0.0.1",
    "port": 5000,
    "username": "",
    "password": "",
    "secret": "",
    "fast_cli": False,
}

COMMANDS = [
    "show ip sla monitor statistics",
    "show track 10",
    "show ip route static",
]

BASE_DIR = Path(__file__).resolve().parent


def capture_snapshot(device: dict, commands: list[str]) -> dict:
    snapshot = {}
    with ConnectHandler(**device) as conn:
        if not conn.check_enable_mode():
            conn.enable()
        for cmd in commands:
            snapshot[cmd] = conn.send_command(cmd)
    return snapshot


def compare_snapshots(before_file: Path, after_file: Path) -> str:
    before_lines = before_file.read_text(encoding="utf-8").splitlines(keepends=True)
    after_lines = after_file.read_text(encoding="utf-8").splitlines(keepends=True)
    return "".join(
        difflib.unified_diff(
            before_lines,
            after_lines,
            fromfile=before_file.name,
            tofile=after_file.name,
        )
    )


if __name__ == "__main__":
    mode = sys.argv[1].lower() if len(sys.argv) > 1 else "before"
    if mode not in ("before", "after"):
        print("Usage: python lab25_diff.py [before|after]")
        sys.exit(1)

    target_file = BASE_DIR / f"t25_{mode}.json"
    print(f"Connecting to R1 (127.0.0.1:5000) for '{mode}' snapshot...")
    data = capture_snapshot(R1, COMMANDS)
    target_file.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(f"Saved: {target_file}")

    before_file = BASE_DIR / "t25_before.json"
    if mode == "after" and before_file.exists():
        print("\n--- Lab 25 State Drift Report ---")
        diff_report = compare_snapshots(before_file, target_file)
        print(diff_report if diff_report else "No state drift detected.")
