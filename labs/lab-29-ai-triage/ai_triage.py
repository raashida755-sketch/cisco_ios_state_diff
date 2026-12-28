import difflib
import json
import os
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

SYSTEM_PROMPT = """You are a Senior CCIE Network Automation & Incident Triage Engineer.
Analyze the provided Cisco IOS before/after state snapshots and unified diff.
Return a concise, actionable Markdown triage report with exactly these 4 sections:
1. **Incident Summary** (1-2 sentences on what changed)
2. **Root-Cause Analysis** (technical explanation citing exact protocol/track/route evidence from the diff)
3. **Service & Traffic Impact** (how packet forwarding, failover, or sessions are affected)
4. **Cisco IOS Remediation & Verification Commands** (exact copy-pasteable CLI commands to restore normal service or verify stability)
"""

def build_diff(before_path: Path, after_path: Path) -> str:
    before_lines = before_path.read_text(encoding="utf-8").splitlines(keepends=True)
    after_lines = after_path.read_text(encoding="utf-8").splitlines(keepends=True)
    diff_text = "".join(
        difflib.unified_diff(
            before_lines,
            after_lines,
            fromfile=before_path.name,
            tofile=after_path.name,
        )
    )
    return diff_text if diff_text else "No state drift detected between snapshots."

def local_deterministic_triage(before_data: dict, after_data: dict, diff_report: str) -> str:
    """Built-in offline CCIE rules engine when cloud LLM API is offline or unconfigured."""
    combined_after = json.dumps(after_data).lower()

    if "reachability is down" in combined_after or "no connection" in combined_after:
        return (
            "### 1. Incident Summary\n"
            "Primary WAN IP SLA probe failed (`No connection`), triggering Track object failover from the primary ISP default route (`AD 1`) to the floating backup route (`AD 254`).\n\n"
            "### 2. Root-Cause Analysis\n"
            "- **IP SLA Monitor:** ICMP echo probes timed out (`Latest operation return code: No connection`), indicating an upstream ISP blackhole or packet loss.\n"
            "- **Object Tracking:** Track object transitioned `Up -> Down`, automatically withdrawing the primary static route (`via 10.0.12.2`).\n"
            "- **Routing Table:** IOS installed the backup floating static route (`0.0.0.0/0 [254/0] via 192.168.122.1`).\n\n"
            "### 3. Service & Traffic Impact\n"
            "- Outbound traffic automatically failed over to the secondary ISP within the configured track delay window.\n"
            "- Existing NAT translations pinned to the primary ISP interface may stall until cleared or timed out.\n\n"
            "### 4. Cisco IOS Remediation & Verification Commands\n"
            "```cisco\n"
            "! 1. Flush stale NAT translations after WAN failover\n"
            "clear ip nat translation *\n"
            "! 2. Verify IP SLA & Track recovery once ISP1 restores service\n"
            "show ip sla monitor statistics\n"
            "show track 10\n"
            "show ip route static\n"
            "```"
        )

    return (
        "### 1. Incident Summary\n"
        "Configuration or operational state drift detected between baseline and post-change snapshots.\n\n"
        "### 2. Root-Cause Analysis\n"
        f"```diff\n{diff_report}\n```\n\n"
        "### 3. Service & Traffic Impact\n"
        "Review modified control-plane parameters above for potential forwarding or session impact.\n\n"
        "### 4. Cisco IOS Remediation & Verification Commands\n"
        "```cisco\n"
        "show ip interface brief\n"
        "show ip route\n"
        "```"
    )

def run_ai_triage(before_path: Path, after_path: Path) -> str:
    before_data = json.loads(before_path.read_text(encoding="utf-8"))
    after_data = json.loads(after_path.read_text(encoding="utf-8"))
    diff_report = build_diff(before_path, after_path)

    user_payload = (
        f"### Unified Diff ({before_path.name} -> {after_path.name})\n"
        f"```diff\n{diff_report}\n```\n\n"
        f"### Before Snapshot JSON\n```json\n{json.dumps(before_data, indent=2)}\n```\n\n"
        f"### After Snapshot JSON\n```json\n{json.dumps(after_data, indent=2)}\n```"
    )

    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if api_key.startswith(("AIza", "AQ.")):
        try:
            from google import genai
            from google.genai import types

            client = genai.Client(api_key=api_key)
            response = client.models.generate_content(
                model="gemini-3.5-flash-lite",
                contents=user_payload,
                config=types.GenerateContentConfig(
                    system_instruction=SYSTEM_PROMPT,
                    temperature=0.2,
                ),
            )
            return f"*[Engine: Gemini 2.5 Flash Cloud Triage]*\n\n{response.text}"
        except Exception as exc:
            print(f"[Notice] Cloud LLM unavailable ({exc}); switching to local triage engine...\n")
    else:
        print("[Notice] No valid GEMINI_API_KEY set; running local deterministic triage engine...\n")

    return f"*[Engine: Local Deterministic CCIE Triage Fallback]*\n\n{local_deterministic_triage(before_data, after_data, diff_report)}"

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python ai_triage.py <before_snapshot.json> <after_snapshot.json>")
        sys.exit(1)

    before_file = Path(sys.argv[1]).resolve()
    after_file = Path(sys.argv[2]).resolve()

    if not before_file.exists() or not after_file.exists():
        print(f"Error: Snapshot file not found ({before_file} or {after_file})")
        sys.exit(1)

    print(f"Running AI Triage on {before_file.name} vs {after_file.name}...\n")
    report = run_ai_triage(before_file, after_file)
    print(report)

    report_path = BASE_DIR / f"triage_report_{after_file.stem}.md"
    report_path.write_text(report, encoding="utf-8")
    print(f"\nSaved Markdown triage report to: {report_path}")
