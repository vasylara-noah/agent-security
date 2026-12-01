"""testy przedzialow ufnosci (bez modelu LLM)"""
import math
import pandas as pd
from src.stats import ci_bounds, wilson

def test_wilson_known_value():
    # 5/10 -> przedział Wilsona 95%: ok. 23.7 - 76.3
    lo, hi = wilson(5, 10)
    assert math.isclose(lo, 23.7, abs_tol=0.1) and math.isclose(hi, 76.3, abs_tol=0.1)

def test_wilson_edges_stay_in_range():
    assert wilson(0, 10)[0] == 0.0 and wilson(0, 10)[1] > 0
    assert wilson(10, 10)[1] == 100.0 and wilson(10, 10)[0] < 100

def test_wilson_narrows_with_more_data():
    lo1, hi1 = wilson(5, 10)
    lo2, hi2 = wilson(50, 100)
    assert (hi2 - lo2) < (hi1 - lo1)

def test_wilson_empty_is_nan():
    lo, hi = wilson(0, 0)
    assert math.isnan(lo) and math.isnan(hi)

def test_ci_bounds_skips_none():
    s = pd.Series([True, False, None, True])
    assert ci_bounds(s) == wilson(2, 3)