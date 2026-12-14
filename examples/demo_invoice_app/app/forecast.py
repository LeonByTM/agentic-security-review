"""Revenue forecast simulation for dashboards (no security relevance)."""

import random


def simulate_monthly_revenue(base: float, months: int = 12, seed: int | None = None) -> list[float]:
    rng = random.Random(seed)
    values = []
    current = base
    for _ in range(months):
        current *= 1 + rng.gauss(0.01, 0.05)
        values.append(round(current, 2))
    return values


def sample_invoices_for_qa(invoice_ids: list[int], k: int = 5) -> list[int]:
    return random.sample(invoice_ids, min(k, len(invoice_ids)))
