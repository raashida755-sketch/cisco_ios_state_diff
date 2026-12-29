import os
import re
import sys
from typing import List, Tuple, Dict, Optional

# Import base sanitizer and global blocklist from Lab 10
LAB10_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "lab-10-unified-cli-orchestrator")
)
if LAB10_DIR not in sys.path:
    sys.path.insert(0, LAB10_DIR)

from netguard_cli import sanitize_diff, desanitize_commands, validate_rollback_safety

# ===========================================================================
# 1. Role-Based & Multi-Vendor Blast-Radius Policies
# ===========================================================================
ROLE_BLOCKLIST_PATTERNS: Dict[str, List[str]] = {
    "core-bgp": [
        r"\bno\s+neighbor\b",
        r"\bclear\s+ip\s+bgp\b",
        r"\bno\s+ip\s+route\s+0\.0\.0\.0\s+0\.0\.0\.0\b",
        r"\bshutdown\b",  # Core transit interfaces cannot be shut down without change window
    ],
    "branch-edge": [
        r"\bno\s+ip\s+route\s+0\.0\.0\.0\s+0\.0\.0\.0\b",
        r"\bno\s+crypto\s+isakmp\b",
        r"\bno\s+interface\s+tunnel\b",
    ],
    "access-switch": [
        r"\bswitchport\s+trunk\s+allowed\s+vlan\s+none\b",
        r"\bno\s+vlan\s+1\b",
    ],
}

VENDOR_BLOCKLIST_PATTERNS: Dict[str, List[str]] = {
    "cisco_ios": [
        r"\bwrite\s+erase\b",
        r"\bno\s+ip\s+cef\b",
    ],
    "arista_eos": [
        r"\bzerotouch\s+cancel\b",
        r"\bdelete\s+flash:startup-config\b",
    ],
    "juniper_junos": [
        r"\brequest\s+system\s+(reboot|halt|zeroize)\b",
        r"\brollback\s+0\b",
    ],
}

# ===========================================================================
# 2. Context-Aware Sanitizer (IPs, ASNs, Hashes + Device Hostnames)
# ===========================================================================
def sanitize_with_hostnames(
    raw_text: str, known_hostnames: Optional[List[str]] = None
) -> Tuple[str, Dict[str, str]]:
    """
    Extend Lab 10's IP/ASN/hash sanitizer to also redact known device hostnames
    (e.g., 'R1' -> '[HOST_1]') before sending diffs to an external LLM.
    """
    sanitized, token_map = sanitize_diff(raw_text)

    if known_hostnames:
        # Sort longest-first so 'R10' is matched before 'R1'
        unique_hosts = sorted(set(known_hostnames), key=len, reverse=True)
        host_counter = 1
        for host in unique_hosts:
            if not host:
                continue
            pattern = re.compile(rf"\b{re.escape(host)}\b")
            if pattern.search(sanitized):
                token = f"[HOST_{host_counter}]"
                token_map[token] = host
                sanitized = pattern.sub(token, sanitized)
                host_counter += 1

    return sanitized, token_map

# ===========================================================================
# 3. Role-Aware & Multi-Vendor Rollback Validator
# ===========================================================================
def evaluate_policy_guardrails(
    commands: List[str],
    role: str = "branch-edge",
    vendor: str = "cisco_ios",
) -> Tuple[bool, str]:
    """
    Validate proposed remediation commands against:
      Layer 1: Global catastrophic command blocklist (Lab 10)
      Layer 2: Vendor-specific destructive commands (Cisco / Arista / Juniper)
      Layer 3: Device role blast-radius policies (core-bgp / branch-edge / access-switch)
    """
    # Layer 1: Global Lab 10 safety check
    base_ok, base_msg = validate_rollback_safety(commands)
    if not base_ok:
        return False, f"[GLOBAL POLICY] {base_msg}"

    # Layer 2: Vendor-specific rules
    vendor_rules = VENDOR_BLOCKLIST_PATTERNS.get(vendor.lower(), [])
    for cmd in commands:
        for pattern in vendor_rules:
            if re.search(pattern, cmd, re.IGNORECASE):
                return (
                    False,
                    f"[VENDOR POLICY: {vendor}] Blocked dangerous command '{cmd}' (matched '{pattern}')",
                )

    # Layer 3: Role-specific blast-radius rules
    role_rules = ROLE_BLOCKLIST_PATTERNS.get(role.lower(), [])
    for cmd in commands:
        for pattern in role_rules:
            if re.search(pattern, cmd, re.IGNORECASE):
                return (
                    False,
                    f"[ROLE POLICY: {role}] Blocked high-blast-radius command '{cmd}' (matched '{pattern}')",
                )

    return True, f"APPROVED_BY_POLICY (role={role}, vendor={vendor})"

# ===========================================================================
# 4. Offline Demonstration & Verification Harness
# ===========================================================================
if __name__ == "__main__":
    print("=" * 72)
    print("LAB 17: ROLE-AWARE & MULTI-VENDOR GUARDRAIL POLICY ENGINE")
    print("=" * 72)

    # Demo 1: Hostname + IP/ASN/Hash Scrubbing & Roundtrip Restoration
    sample_diff = (
        "--- R1_baseline.json\n"
        "+++ R1_current.json\n"
        "+hostname R1\n"
        "+router bgp 65001\n"
        "+ neighbor 198.51.100.10 remote-as 65002\n"
        "+ip route 203.0.113.0 255.255.255.0 10.99.99.254\n"
    )
    scrubbed, tokens = sanitize_with_hostnames(sample_diff, known_hostnames=["R1", "R2"])
    print("\n[1] Scrubbed Diff Sent to Cloud LLM (Zero IPs, ASNs, or Hostnames):")
    print(scrubbed.strip())

    # Demo 2: Role-Aware Policy Enforcement
    test_cases = [
        ("branch-edge", "cisco_ios", ["no ip route 203.0.113.0 255.255.255.0 10.99.99.254"]),
        ("branch-edge", "cisco_ios", ["interface GigabitEthernet0/1", "shutdown"]),
        ("core-bgp", "cisco_ios", ["interface GigabitEthernet0/1", "shutdown"]),
        ("core-bgp", "cisco_ios", ["no neighbor 198.51.100.10 remote-as 65002"]),
        ("core-bgp", "juniper_junos", ["request system reboot"]),
    ]

    print("\n[2] Role & Vendor Policy Evaluation Results:")
    for role, vendor, cmds in test_cases:
        allowed, reason = evaluate_policy_guardrails(cmds, role=role, vendor=vendor)
        status = "PASS " if allowed else "BLOCK"
        print(f"  [{status}] role={role:<13} vendor={vendor:<13} cmds={cmds}")
        print(f"          -> {reason}")
