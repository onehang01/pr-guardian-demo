"""Utility helpers for safe metric calculations."""

from __future__ import annotations


def compute_safe_average(values: list[float]) -> float:
    """Return the arithmetic mean of values, or 0.0 when the sequence is empty."""
    if not values:
        return 0.0
    return round(sum(values) / len(values), 4)
