# Lab 29: Hybrid AI & Deterministic Network Incident Triage CLI Agent

## Overview
* **Objective:** Build an automated network triage CLI agent (`ai_triage.py`) that ingests `before` and `after` Cisco IOS JSON state snapshots, computes unified state drift, and generates a structured 4-section root-cause and IOS remediation report (`triage_report_t25_after.md`).
* **Resilient Hybrid Architecture:**
  * **Primary Cloud Engine:** Uses the `google-genai` SDK (`gemini-3.5-flash-lite`) when `GEMINI_API_KEY` is configured.
  * **Offline CCIE Fallback:** Automatically switches to a deterministic protocol rules engine if the cloud API is unreachable or unconfigured.

## How to Run
```cmd
set GEMINI_API_KEY=your_api_key_here
python labs\lab-29-ai-triage\ai_triage.py labs\lab-25-ipsla-wan-failover\t25_before.json labs\lab-25-ipsla-wan-failover\t25_after.json
```
