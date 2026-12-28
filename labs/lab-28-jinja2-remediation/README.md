# Lab 28: Jinja2 Golden Config Drift Audit & Remediation

## Overview
* **Objective:** Render a standardized Cisco IOS Golden Baseline from YAML variables (`desired_state.yaml`) using Jinja2 (`golden_baseline.j2`), detect missing lines against live running configurations (`R1` and `R2`), apply targeted remediation via Netmiko, and verify idempotency (`0` drift).
* **Verified Workflow:**
  1. `python remediate.py audit` -> Identified missing baseline lines (`no ip domain lookup`, `ip name-server`, `ntp server`, `logging buffered`, `banner motd`, and `exec-timeout 5 0`).
  2. `python remediate.py fix` -> Applied remediation commands and saved `startup-config`.
  3. `python remediate.py audit` -> Verified `COMPLIANT: 0 configuration drift detected`.
