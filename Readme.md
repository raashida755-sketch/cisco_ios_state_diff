# Cisco IOS State-Drift & Automated Triage Framework

Automated Python CLI diagnostic and state-drift auditing framework built with **Netmiko**, **TextFSM**, and **difflib** across 20 enterprise Cisco IOS troubleshooting scenarios.

## Modules & Scripts
- **`checkbgp.py`** — BGP neighbor peering, AS validation, and route-policy drift checks
- **`check_ospf.py`** — OSPF adjacency, area/timer mismatch, and interface verification
- **`check_ipsec.py`** — Site-to-Site IPsec Phase 1/Phase 2 SA, NAT-T (UDP 4500), and Crypto ACL audits
- **`check_mtu.py`** — GRE/IPsec Tunnel Path MTU discovery, DF-bit reachability, and TCP MSS clamping verification

## Workflow
1. Capture `before` JSON baseline snapshot of live router operational state.
2. Apply minimal-impact remediation on Cisco IOS.
3. Capture `after` JSON snapshot and auto-generate a unified **State Drift Report** (`difflib`) verifying exact configuration and operational changes.
