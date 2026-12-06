# Comprehensive Guide to Enterprise Prompt Optimization & Token Reduction

## Executive Overview
Prompt length and cost impact vary by workload, provider tokenizer, model, and cache behavior. Measure these values on the target application before estimating savings.

The **ARES Prompt Compiler** solves this challenge through:
1. **Dynamic Intent Categorization**: Classifying prompts across 5 enterprise categories (`coding_technical`, `data_extraction_json`, `analytical_qa`, `system_directive`, and `creative_writing`).
2. **Multiple Optimization Paths**: Deterministic rules, tenant adapters, LoRA, and provider models are surfaced as separate execution paths.
3. **Fidelity Reporting**: Embedding cosine similarity is reported when measured. It is not a behavioral correctness metric; unavailable checks are returned as `not_measured`.

## Benchmark Results
The checked-in offline evaluation artifact reports 513 records, 42.9% estimated token savings, and 0.8538 mean embedding cosine similarity. Token counting may fall back to a word-count heuristic. The artifact lacks run provenance and does not include behavioral golden tests or a same-holdout comparison across rules, LoRA, and base-model paths, so these figures should not be read as independently reproduced or production performance.

## Getting Started with ARES SDK
```python
from ares_sdk import AresClient

async with AresClient(api_key="your_ares_key") as client:
    optimized = await client.optimize_prompt(
        prompt="Hey AI, could you please write a quick python script to compute fibonacci numbers?",
        domain="engineering"
    )
    print(f"Compressed ({optimized['token_savings_pct']*100:.1f}% savings):")
    print(optimized["optimized_prompt"])
```
