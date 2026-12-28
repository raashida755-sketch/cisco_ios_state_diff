# Cisco IOS Read-Only State Snapshot & Diff Tool

Lightweight network automation and diagnostic toolkit built with **Python**, **Netmiko**, **TextFSM (`ntc-templates`)**, and Python's standard **`difflib`**. Designed to capture structured pre-change and post-change CLI baselines, audit multi-device configurations, and isolate exact network state drift without manual log scanning.

---

## How It Works

1. **Baseline Capture (`before`)**: Connects to Cisco IOS / IOSv / IOSvL2 devices in read-only mode, parses operational CLI outputs (`show ip interface brief`, `show ip bgp summary`, `show ip ospf neighbor`, `show spanning-tree`, etc.) via TextFSM into structured JSON, and writes a `*_before.json` snapshot.
2. **Post-Change Verification (`after`)**: Captures `*_after.json` following a maintenance window or remediation change and runs `difflib.unified_diff` to highlight exact state transitions (interface up/down, neighbor adjacency drops, route changes, or STP root shifts).

---

## Repository Structure

```text
cisco_ios_state_diff/
├── core/                         # Reusable protocol health checks & multi-device inventory
│   ├── automate.py               # Core snapshot & state-drift engine
│   ├── inventory.yaml            # Device connection inventory
│   ├── checkbgp.py               # BGP neighbor & prefix state audit
│   ├── check_ospf.py             # OSPF adjacency & interface audit
│   ├── check_ipsec.py            # IPsec tunnel & crypto session check
│   ├── check_mtu.py              # Interface MTU & path verification
│   ├── before_snapshot.json      # Sample baseline output
│   └── after_snapshot.json       # Sample post-change output
├── labs/                         # Multi-router & switching validation labs (Cisco CML)
│   ├── lab-21-ospf-trunk-diff/   # OSPF adjacency & 802.1Q trunk state diffing
│   ├── lab-22-roas-dhcp-relay/   # Router-on-a-Stick & DHCP relay verification
│   ├── lab-23-stp-root-portfast/ # Spanning Tree root bridge, PortFast & BPDU Guard audit
│   └── lab-26-audit/             # Multi-device SSH configuration backup & audit
└── tickets/                      # Ticket-based troubleshooting baselines & drift logs
    └── t07..t20_*.json           # Pre/post JSON snapshots across fault-isolation scenarios
```

---

## Tech Stack

* **Python 3**
* **Netmiko** (Multi-device SSH / Telnet & console server automation)
* **TextFSM / `ntc-templates`** (Structured CLI parsing into JSON)
* **`difflib` & `PyYAML`** (Automated state comparison & YAML inventory management)

---

## Quick Start

1. **Install dependencies:**
   ```bash
   pip install netmiko ntc-templates pyyaml
   ```
2. **Configure device targets** in `core/inventory.yaml`.
3. **Run a diagnostic or snapshot script:**
   ```bash
   python core/checkbgp.py
   ```

---

*Disclaimer: All JSON snapshots and configuration files in this repository are sanitized lab outputs generated in isolated Cisco Modeling Labs (CML) and GNS3 environments.*
