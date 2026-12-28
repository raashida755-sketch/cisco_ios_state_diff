# Lab 27: Concurrent Multi-Router Audit & CSV/Excel Reporting

## Overview
* **Objective:** Use Python's `concurrent.futures.ThreadPoolExecutor` with Netmiko to audit multiple Cisco IOS routers (`R1` and `R2`) in parallel, parse `show ip interface brief` and `show ip route 0.0.0.0`, and export structured audit tables to CSV (with automatic `.xlsx` export when `pandas`/`openpyxl` are available).
* **Concurrency Benchmark:**
  * `[R2]` Execution Time: `3.06s` (4 interfaces, Default Route: `False`)
  * `[R1]` Execution Time: `3.08s` (3 interfaces, Default Route: `True`)
  * **Total Wall-Clock Execution Time:** `3.15s` (vs. `6.14s` sequential — ~49% latency reduction)

## How to Run
```cmd
python labs\lab-27-concurrent-audit\concurrent_audit.py
```
