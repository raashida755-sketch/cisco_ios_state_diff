Cisco IOS State Diff & AI-Augmented Network Triage Toolkit

Lightweight network automation, state-drift detection, and AI-assisted root-cause triage toolkit built with Python, Netmiko, TextFSM (ntc-templates), difflib, Pydantic, and the Google Gemini API. Designed to capture structured pre-change and post-change CLI baselines, isolate exact network state drift, and generate schema-validated triage reports protected by deterministic read-only command guardrails.

How It Works

1. Deterministic Baseline & Diff (before vs. after): Connects to Cisco IOS / IOSv / IOSvL2 devices in read-only mode, parses operational CLI outputs (show ip interface brief, show ip route, show ip bgp summary, show ip ospf neighbor, show spanning-tree, etc.) via TextFSM into structured JSON, and runs difflib.unified_diff to isolate exact state transitions.
2. AI-Augmented Root-Cause Triage (Gemini + Pydantic): Feeds multi-command telemetry bundles or isolated state diffs to Gemini (gemini-3.5-flash-lite) using a strict NetworkTriageReport Pydantic JSON contract (root_cause, risk_level, ios_commands, confidence_score).
3. Deterministic Command Guardrail (re Allowlist): Audits every AI-suggested IOS command against a strict read-only show allowlist, automatically quarantining mutating or configuration commands (configure terminal, shutdown, no ip route, etc.) before execution.

Repository Structure

text
cisco_ios_state_diff/
├── core/                                    # Reusable protocol health checks & multi-device inventory
│   ├── automate.py                          # Core snapshot & state-drift engine
│   ├── inventory.yaml                       # Device connection inventory
│   ├── checkbgp.py                          # BGP neighbor & prefix state audit
│   ├── check_ospf.py                        # OSPF adjacency & interface audit
│   ├── check_ipsec.py                       # IPsec tunnel & crypto session check
│   ├── check_mtu.py                         # Interface MTU & path verification
│   ├── before_snapshot.json                 # Sample baseline output
│   └── after_snapshot.json                  # Sample post-change output
├── labs/
│   ├── lab-01-chaos-audit/                  # Gemini API smoke test, TextFSM & transport fault handling
│   ├── lab-02-pydantic-triage/              # Strict Pydantic JSON schema enforcement for AI triage
│   ├── lab-03-readonly-guardrail/           # Regex allowlist quarantining mutating IOS CLI commands
│   ├── lab-04-multi-command-correlator/     # Cross-command RIB vs. interface & static route correlation
│   ├── lab-05-state-diff-triage/            # Two-phase baseline vs. live difflib drift triage
│   ├── lab-21-ospf-trunk-diff/              # OSPF adjacency & 802.1Q trunk state diffing (CML)
│   ├── lab-22-roas-dhcp-relay/              # Router-on-a-Stick & DHCP relay verification (CML)
│   ├── lab-23-stp-root-portfast/            # Spanning Tree root bridge, PortFast & BPDU Guard audit (CML)
│   └── lab-26-audit/                        # Multi-device SSH configuration backup & audit (CML)
└── tickets/                                 # Ticket-based troubleshooting baselines & drift logs
    └── t07..t20_*.json                      # Pre/post JSON snapshots across fault-isolation scenarios
Use code with caution.

AI-Augmented Triage Progression (Labs 01–05)


Lab	Script	Engineering Milestone
Lab 01
	lab01_chaos_audit.py	Verified Gemini API connectivity, live TextFSM parsing, and Chaos Monkey exception handling (TIMEOUT_ERROR on powered-off router & AUTH_ERROR on credential mismatch).
Lab 02
	lab02_pydantic_triage.py	Enforced deterministic JSON output contracts using NetworkTriageReport (Pydantic) with response_schema.
Lab 03
	lab03_readonly_guardrail.py	Implemented audit_ios_commands() regex allowlist to permit show checks and quarantine mutating CLI suggestions (guardrail_triggered: true).
Lab 04
	lab04_multi_command_correlator.py	Correlated show ip interface brief, show ip route, and show running-config to flag blackholed static routes missing from the RIB.
Lab 05
	lab05_state_diff_triage.py	Combined difflib.unified_diff (--baseline vs. --audit) with Gemini drift analysis and guardrail verification.

AI-Augmented Triage Progression (Labs 01–05)Export to Sheets

Tech Stack

• Python 3.10+
• Netmiko (Multi-device SSH / Telnet & console server automation)
• TextFSM / ntc-templates (Structured CLI parsing into JSON)
• Google Gemini SDK (google-genai) & Pydantic (Schema-enforced AI root-cause triage)
• difflib, re & PyYAML (Deterministic state comparison, command guardrails & YAML inventory)

Quick Start

1. Install dependencies:bash
pip install netmiko ntc-templates pyyaml pydantic google-genai
Use code with caution.
2. Set your Gemini API key (for Labs 01–05):bash
set GEMINI_API_KEY=your_api_key_here
Use code with caution.
3. Run deterministic protocol checks (core/):bash
python core/checkbgp.py
Use code with caution.
4. Run two-phase AI state-drift triage (labs/lab-05-state-diff-triage/):bash
python labs/lab-05-state-diff-triage/lab05_state_diff_triage.py --baseline
python labs/lab-05-state-diff-triage/lab05_state_diff_triage.py --audit
Use code with caution.
Disclaimer: All JSON snapshots (baseline.json, *_snapshot.json, lab*_result.json) and configuration files in this repository are sanitized lab outputs generated in isolated Cisco Modeling Labs (CML) and GNS3 environments.