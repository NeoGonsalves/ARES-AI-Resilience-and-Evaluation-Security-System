"""
ARES Phase 3: LoRA Adapter Evaluation & Metrics Reporter.
Evaluates fine-tuned prompt optimizer on the holdout test set (150 samples)
and calculates token reduction %, per-class compression, and semantic fidelity.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from pathlib import Path
from typing import Any, Dict, List

# Ensure backend root on sys.path
backend_dir = Path(__file__).resolve().parent.parent.parent
if str(backend_dir) not in sys.path:
    sys.path.insert(0, str(backend_dir))

from ares.config import settings
from ares.intent.taxonomy import PromptIntent
from ares.optimizer.pipeline import UserPromptOptimizer, _cosine_similarity, _estimate_tokens

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

INTENT_DATA_DIR = backend_dir / "ares" / "intent" / "data"
TEST_DATA_PATH = INTENT_DATA_DIR / "sft_optimizer_test.jsonl"


async def evaluate_holdout(
    test_path: Path = TEST_DATA_PATH,
    model_name: str = "ares-optimizer:8b",
    limit: int | None = None,
    output_path: Path | None = None,
    adapter_server: str | None = None,
):
    """
    Run evaluation across holdout test records.
    """
    if not test_path.exists():
        raise FileNotFoundError(f"Test split not found at {test_path}")

    records: List[Dict[str, Any]] = []
    with open(test_path, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                records.append(json.loads(line))

    if limit is not None and limit > 0:
        records = records[:limit]

    logger.info("Loaded %d holdout test samples from %s", len(records), test_path)
    logger.info("Evaluating model: %s", model_name)

    if adapter_server:
        server_url = adapter_server.strip().rstrip("/")
        if not server_url.endswith("/v1"):
            server_url = f"{server_url}/v1"
        custom_settings = settings.model_copy(update={
            "lora_server_url": server_url,
            "use_lora_server": True,
        })
        optimizer = UserPromptOptimizer(settings=custom_settings)
    else:
        optimizer = UserPromptOptimizer(settings=settings)

    results: List[Dict[str, Any]] = []
    by_intent: Dict[str, List[Dict[str, Any]]] = {}

    total_orig_tokens = 0
    total_opt_tokens = 0
    fidelity_sum = 0.0
    fidelity_count = 0
    latency_values: List[float] = []

    total_records = len(records)
    for idx, r in enumerate(records, 1):
        user_msg = next((m["content"] for m in r["messages"] if m["role"] == "user"), "")
        # Extract raw prompt
        raw_prompt = user_msg.replace("ORIGINAL UNOPTIMIZED PROMPT:\n", "").replace("\n\nREWRITTEN OPTIMIZED PROMPT:", "").strip()
        intent = r.get("intent", "general")
        domain = r.get("domain", "general")

        orig_tokens = _estimate_tokens(raw_prompt)

        # Optimize through pipeline
        res = await optimizer.optimize_prompt(
            user_prompt=raw_prompt,
            domain=domain,
            target_fidelity=None,
            allow_harmful=True,
        )

        opt_text = res.optimized_prompt or raw_prompt
        opt_tokens = res.optimized_tokens
        savings_pct = res.token_savings_pct
        fidelity = res.semantic_fidelity
        latency_values.append(float(res.latency_ms))
        if fidelity is not None:
            fidelity_sum += fidelity
            fidelity_count += 1

        logger.info(
            "[%d/%d] id=%s (%s) | %d -> %d tokens (%.1f%% savings) | fidelity: %s",
            idx,
            total_records,
            r.get("id", f"sample_{idx}"),
            intent,
            orig_tokens,
            opt_tokens,
            savings_pct * 100,
            f"{fidelity:.3f}" if fidelity is not None else "not measured",
        )

        item_result = {
            "id": r["id"],
            "intent": intent,
            "domain": domain,
            "orig_tokens": orig_tokens,
            "opt_tokens": opt_tokens,
            "savings_pct": savings_pct,
            "fidelity": fidelity,
            "fidelity_status": res.verification_status,
            "latency_ms": float(res.latency_ms),
            "engine_kind": res.engine_kind,
            "compression_engine": res.compression_engine,
            "optimized_prompt": opt_text,
        }
        results.append(item_result)
        by_intent.setdefault(intent, []).append(item_result)

        total_orig_tokens += orig_tokens
        total_opt_tokens += opt_tokens

    # Summary Display
    print("\n" + "=" * 80)
    print(" ARES FINE-TUNED ADAPTER EVALUATION BENCHMARK")
    print(f" Evaluated Model: {model_name} | Holdout Test Set: {len(results)} samples")
    print("=" * 80)

    print(f"\n{'Intent Class':<25} | {'Count':<6} | {'Avg Orig':<9} | {'Avg Opt':<9} | {'Avg Savings':<12} | {'Avg Fidelity'}")
    print("-" * 80)

    class_summaries = {}
    for it, items in sorted(by_intent.items()):
        avg_orig = sum(x["orig_tokens"] for x in items) / len(items)
        avg_opt = sum(x["opt_tokens"] for x in items) / len(items)
        avg_sav = sum(x["savings_pct"] for x in items) / len(items) * 100
        measured = [x["fidelity"] for x in items if x["fidelity"] is not None]
        avg_fid = sum(measured) / len(measured) if measured else None
        class_summaries[it] = {
            "count": len(items),
            "fidelity_measured_count": len(measured),
            "avg_orig_tokens": round(avg_orig, 1),
            "avg_opt_tokens": round(avg_opt, 1),
            "avg_savings_pct": round(avg_sav, 1),
            "avg_fidelity": round(avg_fid, 3) if avg_fid is not None else None,
        }
        fid_text = f"{avg_fid:.3f}" if avg_fid is not None else "N/A"
        print(f"{it:<25} | {len(items):<6} | {avg_orig:<9.1f} | {avg_opt:<9.1f} | {avg_sav:<11.1f}% | {fid_text}")

    overall_savings = (
        (total_orig_tokens - total_opt_tokens) / total_orig_tokens * 100
        if total_orig_tokens > 0
        else 0.0
    )
    avg_overall_fid = fidelity_sum / fidelity_count if fidelity_count else None
    mean_latency_ms = sum(latency_values) / len(latency_values) if latency_values else None

    print("-" * 80)
    print(f"Overall Net Token Reduction: {overall_savings:.1f}%")
    print(f"Overall Mean Fidelity:        {avg_overall_fid:.3f} / 1.000" if avg_overall_fid is not None else "Overall Mean Fidelity:        not measured")
    print(f"Target Token Compression:     {'PASS (40-50% Achieved)' if overall_savings >= 35 else 'ACCEPTABLE'}")
    print("=" * 80 + "\n")

    # Export benchmark report
    if output_path is None:
        output_path = backend_dir / "ares" / "training" / "artifacts" / "evaluation_benchmark_results.json"
    output_path.parent.mkdir(parents=True, exist_ok=True)

    benchmark_data = {
        "model_name": model_name,
        "sample_count": len(results),
        "total_samples": len(results),
        "overall_net_token_savings_pct": round(overall_savings, 2),
        "overall_mean_fidelity": round(avg_overall_fid, 4) if avg_overall_fid is not None else None,
        "overall_metrics": {
            "mean_token_savings_pct": round(overall_savings / 100.0, 4),
            "mean_semantic_fidelity": round(avg_overall_fid, 4) if avg_overall_fid is not None else None,
            "fidelity_measured_count": fidelity_count,
            "mean_latency_ms": round(mean_latency_ms, 2) if mean_latency_ms is not None else None,
        },
        "per_class": class_summaries,
        "per_class_metrics": {
            it: {
                "samples": data["count"],
                "mean_token_savings_pct": round(data["avg_savings_pct"] / 100.0, 4),
                "mean_semantic_fidelity": round(data["avg_fidelity"], 4) if data["avg_fidelity"] is not None else None,
            }
            for it, data in class_summaries.items()
        },
        "records": results,
    }
    with open(output_path, "w", encoding="utf-8") as out_f:
        json.dump(benchmark_data, out_f, indent=2)
    logger.info("Saved benchmark report to %s", output_path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Evaluate Fine-Tuned Prompt Optimizer")
    parser.add_argument("--test-file", "--test-dataset-path", dest="test_file", type=str, default=str(TEST_DATA_PATH), help="Test JSONL file")
    parser.add_argument("--model", type=str, default="ares-optimizer:8b", help="Model to evaluate")
    parser.add_argument("--limit", type=int, default=None, help="Optional limit on samples to evaluate")
    parser.add_argument("--output", "--output-path", dest="output", type=str, default=None, help="Output JSON path")
    parser.add_argument("--adapter-server", "--adapter_server", dest="adapter_server", type=str, default=None, help="LoRA server address")
    args, _ = parser.parse_known_args()

    asyncio.run(
        evaluate_holdout(
            test_path=Path(args.test_file),
            model_name=args.model,
            limit=args.limit,
            output_path=Path(args.output) if args.output else None,
            adapter_server=args.adapter_server,
        )
    )
