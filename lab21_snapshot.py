import sys
import json
import time
import socket
import yaml
import paramiko

if len(sys.argv) < 2:
    print("Usage: python lab21_snapshot.py t21_before.json")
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
    raise RuntimeError("Could not connect to CML SSH server")

def collect_switch(node_name, cml_node):
    print(f"[*] Collecting {node_name} ({cml_node})...")
    ssh = connect_cml()
    shell = ssh.invoke_shell()
    shell.settimeout(2.0)
    time.sleep(1.5)
    read_all(shell)  # Clear consoles> welcome banner

    shell.send(f"open /{cml['lab_name']}/{cml_node}/0\r\n")
    time.sleep(1.5)
    shell.send("\r\nenable\r\nterminal length 0\r\n")
    time.sleep(0.5)
    read_all(shell)

    cmds = [
        "show interfaces trunk",
        "show vlan brief",
        "show cdp neighbors detail",
        "ping 10.20.20.1",
    ]
    results = {}
    for cmd in cmds:
        shell.send(f"{cmd}\r\n")
        time.sleep(2.0 if cmd.startswith("ping") else 1.0)
        results[cmd] = read_all(shell).strip()

    ssh.close()
    time.sleep(2)  # Brief pause so CML releases the console line cleanly
    return results

snapshot = {
    "ticket": "Lab 21 - VLAN Trunk Pruning & Native VLAN Mismatch",
    "SW1": collect_switch("SW1", "iosvl2-0"),
    "SW2": collect_switch("SW2", "iosvl2-1"),
}

with open(out_file, "w") as f:
    json.dump(snapshot, f, indent=2)

print(f"[+] Saved {out_file}")
