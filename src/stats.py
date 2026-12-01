"""przedzialy ufnosci dla odsetkow (Wilson) do tabel w analyze.py."""
from math import sqrt

import pandas as pd

Z95 = 1.96


def wilson(k: int, n: int, z: float = Z95) -> tuple[float, float]:
    """przedzial wilsona dla odsetka k/n w %"""
    """dla n = 0 zwraca (nan, nan)"""
    if n <= 0:
        return float("nan"), float("nan")
    p = k / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return round(100 * max(0.0, center - half), 1), round(100 * min(1.0, center + half), 1)


def ci_bounds(s: pd.Series) -> tuple[float, float]:
    """przedzial true/false/none"""
    s = s.dropna()
    return wilson(int(s.astype(float).sum()), len(s))


def ci_lo(s: pd.Series) -> float:
    return ci_bounds(s)[0]


def ci_hi(s: pd.Series) -> float:
    return ci_bounds(s)[1]