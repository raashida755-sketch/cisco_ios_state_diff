import os
import time
import socket
import yaml
import paramiko

with open("inventory.yaml", "r") as f:
    inv = yaml.safe_load(f)

cml = inv["cml"]
os.makedirs("backups", exist_ok=True)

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

def run_session(device, show_commands):
    console_path = f"/{cml['lab_name']}/{device['node']}/{device['line']}"
    print(f"\n==================== {device['name']} ====================")

    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(cml["host"], username=cml["username"], password=cml["password"], timeout=10)

    shell = ssh.invoke_shell()
    shell.settimeout(2.0)
    time.sleep(1)
    read_all(shell)  # Clear initial consoles> banner

    shell.send(f"open {console_path}\r\n")
    time.sleep(1.5)
    shell.send("\r\n")
    time.sleep(0.5)
    banner = read_all(shell)

    if "not found" in banner or "in use" in banner:
        print(f"[!] Console issue on {device['name']}: {banner.strip()}")
        ssh.close()
        return

    shell.send("terminal length 0\r\n")
    time.sleep(0.5)
    read_all(shell)

    for cmd in show_commands:
        shell.send(f"{cmd}\r\n")
        time.sleep(1.0)
        print(read_all(shell).strip())

    # Backup running-config
    shell.send("show running-config\r\n")
    time.sleep(1.5)
    running_cfg = read_all(shell)
    with open(f"backups/{device['name']}_running.txt", "w") as out:
        out.write(running_cfg)

    # Cleanly detach from console so the line never stays locked
    shell.send("\x1d")  # Ctrl + ]
    time.sleep(0.5)
    shell.send("quit\r\n")
    time.sleep(0.5)
    ssh.close()
    print(f"[+] Saved backups/{device['name']}_running.txt")

if __name__ == "__main__":
    checks = [
        "show ip interface brief",
        "show ip ospf neighbor",
        "show ip route ospf",
    ]
    for dev in inv["devices"]:
        run_session(dev, checks)
