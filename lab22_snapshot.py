import json
import sys
import time
import socket
import yaml
import paramiko

if len(sys.argv) < 2:
    print("Usage: python lab22_snapshot.py t22_before.json")
    sys.exit(1)

out_file = sys.argv[1]
with open("inventory.yaml", "r") as f:
    inv = yaml.safe_load(f)

cml = inv["cml"]

def read_all(shell):
    chunks = []
    while True:
        try:
            data = shell.recv(16384)
            if not data:
                break
            chunks.append(data.decode(errors="ignore"))
        except socket.timeout:
            break
    return "".join(chunks)

def connect_cml():
    for attempt in range(4):
        try:
            ssh = paramiko.SSHClient()
            ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            ssh.connect(
                cml["host"],
                username=cml["username"],
                password=cml["password"],
                timeout=15,
                banner_timeout=30,
                auth_timeout=30,
            )
            return ssh
        except Exception as e:
            print(f"[!] SSH attempt {attempt + 1} retrying ({e})...")
            time.sleep(3)

def collect_node(node_name, cml_node, cmds):
    print(f"[*] Collecting {node_name} ({cml_node})...")
    ssh = connect_cml()
    shell = ssh.invoke_shell()
    shell.settimeout(2.0)
    time.sleep(1.5)
    read_all(shell)

    shell.send(f"open /{cml['lab_name']}/{cml_node}/0\r\n")
    time.sleep(1.5)
    shell.send("\r\nenable\r\nterminal length 0\r\n")
    time.sleep(0.5)
    read_all(shell)

    results = {}
    for cmd in cmds:
        shell.send(f"{cmd}\r\n")
        time.sleep(2.0 if cmd.startswith("ping") else 1.0)
        results[cmd] = read_all(shell).strip()

    ssh.close()
    time.sleep(2)
    return results

snapshot = {
    "ticket": "Lab 22 - Router-on-a-Stick (ROAS) & DHCP Relay",
    "R1": collect_node("R1", "iosv-0", [
        "show ip interface brief",
        "show running-config interface GigabitEthernet0/2.30"
    ]),
    "R2": collect_node("R2", "iosv-1", [
        "show ip dhcp binding",
        "show ip dhcp pool"
    ]),
    "SW2": collect_node("SW2", "iosvl2-1", [
        "show ip interface brief",
        "ping 10.12.0.2"
    ])
}

with open(out_file, "w") as f:
    json.dump(snapshot, f, indent=2)

print(f"[+] Saved {out_file}")
