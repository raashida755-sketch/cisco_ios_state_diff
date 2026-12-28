import json
import time
import difflib
from pathlib import Path
import yaml
from netmiko import ConnectHandler, redispatch

with open("inventory.yaml", encoding="utf-8") as f:
    config = yaml.safe_load(f)

cml_params = config["cml_host"]
commands = [
    "show interfaces trunk",
    "show vlan brief",
    "show cdp neighbors detail",
    "ping 10.20.20.1",
]

after_state = {"ticket": "Lab 21 - VLAN Trunk Pruning & Native VLAN Mismatch"}

for dev in config["devices"]:
    if dev["name"] not in ("SW1", "SW2"):
        continue
    name = dev["name"]
    console_cmd = f"open {dev['console_path']}"
    after_state[name] = {}

    with ConnectHandler(**cml_params) as conn:
        conn.write_channel(console_cmd + "\n")
        time.sleep(2)
        conn.write_channel("\n")
        time.sleep(1)

        redispatch(conn, device_type="cisco_ios")
        if not conn.check_enable_mode():
            conn.write_channel("enable\n")
            time.sleep(1)

        for cmd in commands:
            after_state[name][cmd] = conn.send_command(cmd)

        conn.write_channel("\x1d")
        time.sleep(0.5)

Path("lab21_after.json").write_text(json.dumps(after_state, indent=2), encoding="utf-8")
print("[+] Saved lab21_after.json\n")

before_state = json.loads(Path("lab21_before.json").read_text(encoding="utf-8"))

for sw in ("SW1", "SW2"):
    print(f"=== STATE DRIFT: {sw} ===")
    for cmd in commands:
        before_lines = before_state[sw][cmd].splitlines()
        after_lines = after_state[sw][cmd].splitlines()
        diff = list(difflib.unified_diff(before_lines, after_lines, fromfile="before", tofile="after", lineterm=""))
        if diff:
            print(f"\n--- {cmd} ---")
            print("\n".join(diff))
