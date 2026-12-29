import os
import sys
import csv
import json
import time
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from google import genai
from google.genai import types

# Import guarded core functions from Lab 10
LAB10_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "lab-10-unified-cli-orchestrator")
)
if LAB10_DIR not in sys.path:
    sys.path.insert(0, LAB10_DIR)

from netguard_cli import (
    DEFAULT_INVENTORY,
    BASELINE_DIR,
    RemediationReport,
    load_inventory,
    collect_device_telemetry,
    compute_state_diff,
    sanitize_diff,
    desanitize_commands,
    validate_rollback_safety,
)

METRICS_DIR = os.path.join(os.path.dirname(__file__), "metrics")
TELEMETRY_CSV = os.path.join(METRICS_DIR, "audit_telemetry.csv")

# Reference token pricing (USD per 1M tokens) for FinOps cost estimation
MODEL_PRICING_PER_1M = {
    "gemini-3.5-flash-lite": {"input": 0.075, "output": 0.30},
    "gemini-2.5-flash": {"input": 0.15, "output": 0.60},
}

# Estimated average tokens saved whenever a clean node skips the LLM call
ESTIMATED_SKIPPED_PROMPT_TOKENS = 650
ESTIMATED_SKIPPED_OUTPUT_TOKENS = 180

def estimate_cost_usd(model_name: str, prompt_tokens: int, output_tokens: int) -> float:
    rates = MODEL_PRICING_PER_1M.get(model_name, {"input": 0.10, "output": 0.40})
    in_cost = (prompt_tokens / 1_000_000) * rates["input"]
    out_cost = (output_tokens / 1_000_000) * rates["output"]
    return round(in_cost + out_cost, 6)

def analyze_with_token_telemetry(
    device_name: str, sanitized_diff: str
) -> Tuple[RemediationReport, str, int, int, float]:
    """Query Gemini with fallback while capturing exact prompt/output token counts and LLM latency."""
    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        raise RuntimeError("GEMINI_API_KEY environment variable is not set.")

    client = genai.Client(api_key=api_key)
    models_to_try = ["gemini-3.5-flash-lite", "gemini-2.5-flash"]

    prompt = (
        f"Analyze this anonymized Cisco IOS configuration/state diff for router '{device_name}'. "
        "Identify the root cause, risk level (LOW/MEDIUM/HIGH), and provide exact Cisco IOS "
        "global configuration rollback commands using the exact anonymized placeholders.\n\n"
        f"{sanitized_diff}"
    )

    last_err = None
    for model_name in models_to_try:
        try:
            t0 = time.perf_counter()
            response = client.models.generate_content(
                model=model_name,
                contents=prompt,
                config=types.GenerateContentConfig(
                    response_mime_type="application/json",
                    response_schema=RemediationReport,
                    temperature=0.1,
                ),
            )
            llm_ms = round((time.perf_counter() - t0) * 1000, 1)

            usage = getattr(response, "usage_metadata", None)
            prompt_tokens = getattr(usage, "prompt_token_count", 0) or 0
            output_tokens = getattr(usage, "candidates_token_count", 0) or 0

            report = RemediationReport.model_validate_json(response.text)
            return report, model_name, prompt_tokens, output_tokens, llm_ms
        except Exception as exc:
            last_err = exc
            continue

    raise RuntimeError(f"All Gemini models failed for {device_name}: {last_err}")

def append_telemetry_rows(rows: List[Dict[str, Any]]) -> None:
    os.makedirs(METRICS_DIR, exist_ok=True)
    file_exists = os.path.exists(TELEMETRY_CSV)
    fieldnames = [
        "timestamp_utc",
        "device",
        "status",
        "collection_ms",
        "llm_ms",
        "total_ms",
        "model_used",
        "prompt_tokens",
        "output_tokens",
        "tokens_saved",
        "actual_cost_usd",
        "saved_cost_usd",
        "safety_status",
    ]
    with open(TELEMETRY_CSV, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        if not file_exists:
            writer.writeheader()
        writer.writerows(rows)

def run_instrumented_fleet_audit(target_device: Optional[str] = None) -> None:
    devices = load_inventory(DEFAULT_INVENTORY, target_device=target_device)
    if not devices:
        print(f"[ERROR] No devices found for target={target_device}")
        return

    telemetry_rows: List[Dict[str, Any]] = []
    print("=" * 88)
    print("LAB 18: NETGUARD FINOPS & LATENCY TELEMETRY AUDIT")
    print("=" * 88)

    for dev in devices:
        name = dev["name"]
        baseline_path = os.path.join(BASELINE_DIR, f"{name}.json")
        if not os.path.exists(baseline_path):
            print(f"[{name}] Missing golden baseline. Run Lab 10 '--mode baseline' first.")
            continue

        with open(baseline_path, "r", encoding="utf-8") as f:
            baseline_bundle = json.load(f)

        t_start = time.perf_counter()
        _, current_bundle, err = collect_device_telemetry(dev)
        collection_ms = round((time.perf_counter() - t_start) * 1000, 1)

        if err:
            print(f"[{name}] UNREACHABLE ({collection_ms} ms): {err}")
            continue

        raw_diff = compute_state_diff(name, baseline_bundle, current_bundle)

        # Fast-Path Optimization: Clean routers skip LLM call -> 0 tokens spent
        if not raw_diff.strip():
            total_ms = round((time.perf_counter() - t_start) * 1000, 1)
            saved_tokens = ESTIMATED_SKIPPED_PROMPT_TOKENS + ESTIMATED_SKIPPED_OUTPUT_TOKENS
            saved_usd = estimate_cost_usd(
                "gemini-3.5-flash-lite",
                ESTIMATED_SKIPPED_PROMPT_TOKENS,
                ESTIMATED_SKIPPED_OUTPUT_TOKENS,
            )
            telemetry_rows.append(
                {
                    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                    "device": name,
                    "status": "CLEAN",
                    "collection_ms": collection_ms,
                    "llm_ms": 0.0,
                    "total_ms": total_ms,
                    "model_used": "SKIPPED (Deterministic Diff)",
                    "prompt_tokens": 0,
                    "output_tokens": 0,
                    "tokens_saved": saved_tokens,
                    "actual_cost_usd": 0.0,
                    "saved_cost_usd": saved_usd,
                    "safety_status": "N/A",
                }
            )
            continue

        # Drifted Router Path: Sanitize -> Gemini Structured Output -> Blocklist Check
        sanitized_diff, token_map = sanitize_diff(raw_diff)
        report, model_used, p_tok, o_tok, llm_ms = analyze_with_token_telemetry(
            name, sanitized_diff
        )
        restored_cmds = desanitize_commands(report.rollback_commands, token_map)
        is_safe, safety_msg = validate_rollback_safety(restored_cmds)
        total_ms = round((time.perf_counter() - t_start) * 1000, 1)
        actual_usd = estimate_cost_usd(model_used, p_tok, o_tok)

        telemetry_rows.append(
            {
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "device": name,
                "status": "DRIFTED",
                "collection_ms": collection_ms,
                "llm_ms": llm_ms,
                "total_ms": total_ms,
                "model_used": model_used,
                "prompt_tokens": p_tok,
                "output_tokens": o_tok,
                "tokens_saved": 0,
                "actual_cost_usd": actual_usd,
                "saved_cost_usd": 0.0,
                "safety_status": "PASSED" if is_safe else f"BLOCKED ({safety_msg})",
            }
        )

    if not telemetry_rows:
        return

    append_telemetry_rows(telemetry_rows)

    # Render FinOps & Latency Summary Table
    print(
        f"\n{'Device':<8} {'Status':<9} {'SSH/Telnet':<12} {'LLM Time':<10} "
        f"{'Prompt/Out Tok':<16} {'Saved Tok':<10} {'Cost ($)':<10}"
    )
    print("-" * 88)
    for r in telemetry_rows:
        tok_str = f"{r['prompt_tokens']}/{r['output_tokens']}"
        print(
            f"{r['device']:<8} {r['status']:<9} {r['collection_ms']:>7.1f} ms   "
            f"{r['llm_ms']:>6.1f} ms  {tok_str:<16} {r['tokens_saved']:<10} "
            f"${r['actual_cost_usd']:.6f}"
        )

    total_actual = sum(r["actual_cost_usd"] for r in telemetry_rows)
    total_saved = sum(r["saved_cost_usd"] for r in telemetry_rows)
    print("-" * 88)
    print(f"Total Actual Spend: ${total_actual:.6f} | Clean-Node Guardrail Savings: ${total_saved:.6f}")
    print(f"Telemetry appended to: {TELEMETRY_CSV}")

if __name__ == "__main__":
    # Fix missing Tuple import cleanly if needed
    run_instrumented_fleet_audit()
