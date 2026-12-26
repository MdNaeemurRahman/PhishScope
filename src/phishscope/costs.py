"""The cost of API requests from their usage, at list prices.

Some refusals are not billed, so treat a total as an upper bound.
"""

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Price:
    """US dollars per million tokens."""

    input: float
    output: float
    cache_read: float


CACHE_WRITE_FACTOR = 1.25  # writes to the 5-minute cache, relative to input

PRICES = {
    "claude-opus-5-6": Price(4, 20, 0.20),
    "claude-opus-5-5": Price(4, 20, 0.20),
    "claude-opus-5": Price(5, 25, 0.50),
    "claude-opus-4-8": Price(5, 25, 0.50),
    "claude-sonnet-5-6": Price(2, 10, 0.10),
    "claude-sonnet-5-5": Price(2, 10, 0.10),
    "claude-sonnet-5": Price(2, 10, 0.20),
    "claude-haiku-5-5": Price(0.10, 0.50, 0.01),
}
# Haiku 5.5 charges more for longer prompts. Our requests are far shorter than this.
PROMPT_LIMITS = {"claude-haiku-5-5": 100_000}


def request_cost(usage: dict[str, Any]) -> float | None:
    """The cost of one request. `usage` is the API's usage object plus the reply's "model".

    Returns None for a model that is not in the price list, rather than guessing.
    """
    iterations = usage.get("iterations") or []
    if not iterations:
        return _token_cost(usage, usage.get("model"))
    fell_back = any(entry.get("type") == "fallback_message" for entry in iterations)
    total = 0.0
    for entry in iterations:
        # An entry without a model belongs to the reply's model only if nothing fell back.
        cost = _token_cost(entry, entry.get("model") or (None if fell_back else usage.get("model")))
        if cost is None:
            return None
        total += cost
    return total


def total_cost(requests: list[dict[str, Any]]) -> float | None:
    costs = [request_cost(usage) for usage in requests]
    return None if None in costs else sum(costs, 0.0)


def _token_cost(tokens: dict[str, Any], model: str | None) -> float | None:
    price = PRICES.get(model)
    if price is None:
        return None
    prompt = sum(
        tokens.get(name) or 0
        for name in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")
    )
    if prompt > PROMPT_LIMITS.get(model, prompt):
        return None
    return (
        (tokens.get("input_tokens") or 0) * price.input
        + (tokens.get("cache_creation_input_tokens") or 0) * price.input * CACHE_WRITE_FACTOR
        + (tokens.get("cache_read_input_tokens") or 0) * price.cache_read
        + (tokens.get("output_tokens") or 0) * price.output
    ) / 1_000_000
