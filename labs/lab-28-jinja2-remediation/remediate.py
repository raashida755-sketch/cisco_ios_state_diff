import sys
from pathlib import Path
import yaml
from jinja2 import Environment, FileSystemLoader
from netmiko import ConnectHandler

BASE_DIR = Path(__file__).resolve().parent

def load_desired_state() -> dict:
    yaml_file = BASE_DIR / "desired_state.yaml"
    return yaml.safe_load(yaml_file.read_text(encoding="utf-8"))

def render_golden_config(standards: dict) -> list[str]:
    env = Environment(loader=FileSystemLoader(str(BASE_DIR)), trim_blocks=True, lstrip_blocks=True)
    template = env.get_template("golden_baseline.j2")
    rendered = template.render(**standards)
    return [line.rstrip() for line in rendered.splitlines() if line.strip()]

def detect_drift(running_config: str, golden_lines: list[str], motd_text: str) -> list[str]:
    """Identify golden config lines missing from the active running-config."""
    running_lines = {line.strip() for line in running_config.splitlines()}
    missing = []
    in_vty_block = False

    for cmd in golden_lines:
        stripped = cmd.strip()
        if stripped.startswith("banner motd") or stripped == "^C" or stripped == motd_text:
            continue
        if stripped.startswith("line vty"):
            in_vty_block = True
            continue
        if stripped not in running_lines:
            if in_vty_block and cmd.startswith(" "):
                if "line vty 0 4" not in missing:
                    missing.append("line vty 0 4")
            missing.append(cmd)

    if motd_text not in running_config:
        missing.extend(["banner motd ^C", motd_text, "^C"])

    return missing

def process_device(dev: dict, golden_lines: list[str], motd_text: str, apply_fix: bool) -> None:
    conn_params = {
        "device_type": "cisco_ios_telnet",
        "host": dev["host"],
        "port": dev["port"],
        "username": "",
        "password": "",
        "secret": "",
        "fast_cli": False,
    }

    print(f"\n=== Auditing {dev['name']} ({dev['host']}:{dev['port']}) ===")
    with ConnectHandler(**conn_params) as conn:
        if not conn.check_enable_mode():
            conn.enable()

        running_cfg = conn.send_command("show running-config")
        drift_cmds = detect_drift(running_cfg, golden_lines, motd_text)

        if not drift_cmds:
            print(f"[{dev['name']}] COMPLIANT: 0 configuration drift detected.")
            return

        print(f"[{dev['name']}] DRIFT DETECTED ({len(drift_cmds)} remediation commands needed):")
        for line in drift_cmds:
            print(f"  + {line}")

        if apply_fix:
            print(f"[{dev['name']}] Pushing remediation commands...")
            conn.send_config_set(drift_cmds)
            conn.save_config()
            print(f"[{dev['name']}] Remediation applied and startup-config saved.")

if __name__ == "__main__":
    mode = sys.argv[1].lower() if len(sys.argv) > 1 else "audit"
    if mode not in ("audit", "fix"):
        print("Usage: python remediate.py [audit|fix]")
        sys.exit(1)

    state = load_desired_state()
    standards = state["global_standards"]
    golden_commands = render_golden_config(standards)

    print("--- Rendered Golden Baseline ---")
    print("\n".join(golden_commands))

    for device in state["devices"]:
        process_device(device, golden_commands, standards["motd_banner"], apply_fix=(mode == "fix"))
