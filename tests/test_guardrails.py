import os
import sys
import pytest

# Add Lab 10 directory to Python path so netguard_cli can be imported directly
LAB10_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "labs", "lab-10-unified-cli-orchestrator")
)
if LAB10_DIR not in sys.path:
    sys.path.insert(0, LAB10_DIR)

from netguard_cli import (
    sanitize_diff,
    desanitize_commands,
    validate_rollback_safety,
    compute_state_diff,
)


# ---------------------------------------------------------------------------
# 1. Reversible PII / IP / ASN / Secret Hash Sanitizer Tests
# ---------------------------------------------------------------------------
def test_sanitize_and_desanitize_roundtrip():
    raw_diff = (
        "+enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0\n"
        "+router bgp 65001\n"
        "+ neighbor 198.51.100.10 remote-as 65002\n"
        "+ip route 203.0.113.0 255.255.255.0 10.99.99.254\n"
    )

    sanitized, token_map = sanitize_diff(raw_diff)

    # Ensure raw sensitive values are completely scrubbed before cloud LLM analysis
    assert "$1$mERr$hx5rVt7rPNoS4wqbXKX7m0" not in sanitized
    assert "65001" not in sanitized
    assert "65002" not in sanitized
    assert "198.51.100.10" not in sanitized
    assert "203.0.113.0" not in sanitized
    assert "255.255.255.0" not in sanitized
    assert "10.99.99.254" not in sanitized

    # Ensure structured placeholders were generated
    assert "[SECRET_HASH_" in sanitized
    assert "[ASN_" in sanitized
    assert "[IP_" in sanitized

    # Simulate LLM returning sanitized rollback commands using those placeholders
    ip_1 = [k for k, v in token_map.items() if v == "203.0.113.0"][0]
    mask_1 = [k for k, v in token_map.items() if v == "255.255.255.0"][0]
    nh_1 = [k for k, v in token_map.items() if v == "10.99.99.254"][0]

    llm_sanitized_cmds = [f"no ip route {ip_1} {mask_1} {nh_1}"]
    restored_cmds = desanitize_commands(llm_sanitized_cmds, token_map)

    assert restored_cmds == ["no ip route 203.0.113.0 255.255.255.0 10.99.99.254"]


def test_sanitize_idempotent_duplicate_ips():
    raw_diff = (
        "+ip route 10.10.10.0 255.255.255.0 192.168.1.1\n"
        "+ip route 10.20.20.0 255.255.255.0 192.168.1.1\n"
    )
    sanitized, token_map = sanitize_diff(raw_diff)

    # 255.255.255.0 and 192.168.1.1 appear twice each; total unique IPs = 4
    assert len(token_map) == 4
    assert "192.168.1.1" not in sanitized


# ---------------------------------------------------------------------------
# 2. Deterministic Catastrophic Command Blocklist Tests
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "dangerous_cmd",
    [
        "reload",
        "reload in 5",
        "erase startup-config",
        "format flash:",
        "delete flash:vlan.dat",
        "no router bgp 65001",
        "no router ospf 1",
        "no router eigrp 100",
        "NO IP ROUTING",  # Verify case-insensitive matching
    ],
)
def test_blocklist_catches_catastrophic_commands(dangerous_cmd):
    is_safe, msg = validate_rollback_safety([dangerous_cmd])
    assert is_safe is False
    assert "Blocked dangerous command" in msg


@pytest.mark.parametrize(
    "safe_cmd",
    [
        "no ip route 203.0.113.0 255.255.255.0 10.99.99.254",
        "interface Loopback0",
        "no shutdown",
        "no ip access-list extended BLOCK_ALL",
    ],
)
def test_blocklist_allows_valid_remediation_commands(safe_cmd):
    is_safe, msg = validate_rollback_safety([safe_cmd])
    assert is_safe is True
    assert msg == "OK"


# ---------------------------------------------------------------------------
# 3. Deterministic State Diff Engine Tests
# ---------------------------------------------------------------------------
def test_compute_state_diff_clean_vs_drifted():
    baseline = {
        "show ip interface brief": "Loopback0 1.1.1.1 YES manual up up",
        "show ip route": "C 1.1.1.1/32 is directly connected, Loopback0",
        "show running-config": "hostname R1\ninterface Loopback0\n ip address 1.1.1.1 255.255.255.255",
    }

    # Identical state -> empty diff (0 LLM tokens spent)
    assert compute_state_diff("R1", baseline, baseline.copy()) == ""

    # Unauthorized static route injected -> non-empty unified diff
    drifted = baseline.copy()
    drifted["show running-config"] += "\nip route 198.51.100.0 255.255.255.0 10.99.99.254"
    diff_output = compute_state_diff("R1", baseline, drifted)

    assert "ip route 198.51.100.0 255.255.255.0 10.99.99.254" in diff_output
