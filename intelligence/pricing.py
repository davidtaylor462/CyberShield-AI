"""What model calls cost."""

# USD per million input and output tokens.
PRICES = {
    "claude-opus-5-6": (4.0, 20.0),
    "claude-sonnet-5-6": (2.0, 10.0),
    # These may serve a refused request through fallbacks.
    "claude-opus-5-5": (4.0, 20.0),
    "claude-opus-4-8": (5.0, 25.0),
    "claude-sonnet-5-5": (2.0, 10.0),
    "claude-sonnet-5": (2.0, 10.0),
    "simulated": (0.0, 0.0),
}


def cost_usd(by_model: dict[str, dict[str, int]]) -> float | None:
    """None when a model has no known price."""
    if any(model not in PRICES for model in by_model):
        return None
    return sum(
        (tokens["input_tokens"] * PRICES[model][0] + tokens["output_tokens"] * PRICES[model][1])
        / 1_000_000
        for model, tokens in by_model.items()
    )
