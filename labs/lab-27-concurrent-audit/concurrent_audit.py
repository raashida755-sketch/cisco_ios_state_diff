import csv
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from netmiko import ConnectHandler

BASE_DIR = Path(__file__).resolve().parent

DEVICES = [
    {
        "name": "R1",
        "device_type": "cisco_ios_telnet",
        "host": "127.0.0.1",
        "port": 5000,
        "username": "",
        "password": "",
        "secret": "",
        "fast_cli": False,
    },
    {
        "name": "R2",
        "device_type": "cisco_ios_telnet",
        "host": "127.0.0.1",
        "port": 5001,
        "username": "",
        "password": "",
        "secret": "",
        "fast_cli": False,
    },
]


def parse_ip_int_brief(device_name: str, raw_output: str) -> list[dict]:
    """Parse 'show ip interface brief' into structured rows."""
    rows = []
    for line in raw_output.splitlines():
        parts = line.split()
        if len(parts) >= 6 and parts[0] != "Interface":
            rows.append(
                {
                    "Router": device_name,
                    "Interface": parts[0],
                    "IP_Address": parts[1],
                    "OK": parts[2],
                    "Method": parts[3],
                    "Status": parts[4] if parts[4] != "administratively" else "administratively down",
                    "Protocol": parts[-1],
                }
            )
    return rows


def audit_device(device_cfg: dict) -> dict:
    """Connect to a single router and collect structured interface & version data."""
    name = device_cfg["name"]
    conn_params = {k: v for k, v in device_cfg.items() if k != "name"}
    start = time.perf_counter()

    try:
        with ConnectHandler(**conn_params) as conn:
            if not conn.check_enable_mode():
                conn.enable()
            int_brief = conn.send_command("show ip interface brief")
            default_route = conn.send_command("show ip route 0.0.0.0")

        elapsed = round(time.perf_counter() - start, 2)
        parsed_interfaces = parse_ip_int_brief(name, int_brief)
        has_default_route = "0.0.0.0" in default_route and "not in table" not in default_route.lower()

        return {
            "router": name,
            "reachable": True,
            "elapsed_sec": elapsed,
            "default_route_present": has_default_route,
            "interfaces": parsed_interfaces,
            "error": "",
        }
    except Exception as exc:
        elapsed = round(time.perf_counter() - start, 2)
        return {
            "router": name,
            "reachable": False,
            "elapsed_sec": elapsed,
            "default_route_present": False,
            "interfaces": [],
            "error": str(exc),
        }


def export_reports(results: list[dict]) -> Path:
    """Export interface audit rows to CSV (and Excel if pandas/openpyxl exist)."""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_path = BASE_DIR / f"network_audit_{timestamp}.csv"

    all_rows = []
    for res in results:
        if res["reachable"]:
            for iface in res["interfaces"]:
                iface["Default_Route_Present"] = res["default_route_present"]
                iface["Audit_Time_Sec"] = res["elapsed_sec"]
                all_rows.append(iface)
        else:
            all_rows.append(
                {
                    "Router": res["router"],
                    "Interface": "N/A",
                    "IP_Address": "N/A",
                    "OK": "NO",
                    "Method": "N/A",
                    "Status": "UNREACHABLE",
                    "Protocol": res["error"],
                    "Default_Route_Present": False,
                    "Audit_Time_Sec": res["elapsed_sec"],
                }
            )

    fieldnames = [
        "Router",
        "Interface",
        "IP_Address",
        "OK",
        "Method",
        "Status",
        "Protocol",
        "Default_Route_Present",
        "Audit_Time_Sec",
    ]

    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(all_rows)

    # Optional Excel (.xlsx) export if pandas + openpyxl are installed
    try:
        import pandas as pd  # type: ignore

        xlsx_path = BASE_DIR / f"network_audit_{timestamp}.xlsx"
        pd.DataFrame(all_rows).to_excel(xlsx_path, index=False)
        print(f"Excel report saved: {xlsx_path}")
    except ImportError:
        pass

    return csv_path


if __name__ == "__main__":
    total_start = time.perf_counter()
    print(f"Starting concurrent audit across {len(DEVICES)} routers...\n")

    audit_results = []
    with ThreadPoolExecutor(max_workers=len(DEVICES)) as executor:
        future_map = {executor.submit(audit_device, dev): dev["name"] for dev in DEVICES}
        for future in as_completed(future_map):
            res = future.result()
            audit_results.append(res)
            status_tag = "OK" if res["reachable"] else f"FAILED ({res['error']})"
            print(
                f"[{res['router']}] Status: {status_tag} | "
                f"Interfaces: {len(res['interfaces'])} | "
                f"Default Route: {res['default_route_present']} | "
                f"Time: {res['elapsed_sec']}s"
            )

    # Sort output consistently by router name
    audit_results.sort(key=lambda x: x["router"])
    report_file = export_reports(audit_results)
    total_elapsed = round(time.perf_counter() - total_start, 2)

    print(f"\nCSV report saved:   {report_file}")
    print(f"Total concurrent execution time: {total_elapsed}s")
