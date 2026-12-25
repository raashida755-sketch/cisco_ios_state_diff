import time
from datetime import datetime
from pathlib import Path
import yaml
from netmiko import ConnectHandler, redispatch

with open("inventory.yaml", encoding="utf-8") as f:
    config = yaml.safe_load(f)

cml_params = config["cml_host"]
timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
backup_dir = Path("backups")
backup_dir.mkdir(exist_ok=True)

for router in config["routers"]:
    name = router["name"]
    console_cmd = f'open "{router["console_path"]}"'
    try:
        print(f"[*] Connecting to {name} via CML Console Server...")
        with ConnectHandler(**cml_params) as conn:
            conn.write_channel(console_cmd + "\n")
            time.sleep(1.5)
            conn.write_channel("\n")
            time.sleep(1)

            redispatch(conn, device_type="cisco_ios")

            running_cfg = conn.send_command("show running-config")
            ospf_nbrs = conn.send_command("show ip ospf neighbor")

            backup_file = backup_dir / f"{name}_running_{timestamp}.cfg"
            backup_file.write_text(running_cfg, encoding="utf-8")

            print(f"[+] {name} backup saved -> {backup_file}")
            print(f"    OSPF Neighbors:\n{ospf_nbrs}\n{'-'*55}")

            conn.write_channel("\x1d")
            time.sleep(0.5)
    except Exception as e:
        print(f"[!] Error auditing {name}: {e}")
