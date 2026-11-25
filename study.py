"""Which detector, on which representation, surfaces attacks in an analyst's daily alert budget?"""
import time

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score

from detect import explain, isolation_forest, lof, robust_z_max
from features import FEATURES, flow_features, window_features
from flows import make_flows

ALERTS_PER_DAY = 50
ATTACKS = ["port_scan", "exfiltration", "brute_force", "beaconing"]


def caught(labels: pd.Series, score: np.ndarray, budget: int) -> dict:
    top = np.argsort(score)[::-1][:budget]
    hit = set(labels.iloc[top])
    out = {a: ("yes" if a in hit else "-") for a in ATTACKS}
    out["attack alerts in budget"] = int((labels.iloc[top] != "normal").sum())
    return out


flows = make_flows()
days = flows["ts"].dt.normalize().nunique()
budget = ALERTS_PER_DAY * days
print(f"{len(flows):,} flows, {(flows.attack != 'normal').sum():,} malicious, {days} days; "
      f"analyst budget {ALERTS_PER_DAY} alerts/day = {budget} alerts for the week\n")

rows = []
ff = flow_features(flows)
t0 = time.perf_counter()
s = isolation_forest(ff)
rows.append({"representation": "each flow alone", "detector": "isolation forest",
             "PR-AUC": average_precision_score(flows.attack != "normal", s), **caught(flows.attack, s, budget),
             "secs": time.perf_counter() - t0})

win = window_features(flows)
X = win[FEATURES]
for name, fn in (("robust z-score (max)", robust_z_max), ("local outlier factor", lof), ("isolation forest", isolation_forest)):
    t0 = time.perf_counter()
    s = fn(X)
    rows.append({"representation": "host x 15-min window", "detector": name,
                 "PR-AUC": average_precision_score(win.attack != "normal", s), **caught(win.attack, s, budget),
                 "secs": time.perf_counter() - t0})
    if name == "isolation forest":
        iso = s

pd.set_option("display.width", 160)
print(pd.DataFrame(rows).round({"PR-AUC": 3, "secs": 1}).to_string(index=False))

print(f"\nwindows: {len(win):,} total, {(win.attack != 'normal').sum()} contain attack traffic")
print("\nwhy the top isolation-forest alerts fired:")
for i in np.argsort(iso)[::-1][:6]:
    r = win.iloc[i]
    print(f"  {r['window']:%a %H:%M} {r['src']:12s} [{r['attack']:12s}] " + "; ".join(explain(X, i)))

print("\nwithout the two 'behaviour' features (rare destination share, timing regularity):")
X2 = X.drop(columns=["rare_dst_share", "gap_cv"])
s2 = isolation_forest(X2)
print(f"  isolation forest PR-AUC {average_precision_score(win.attack != 'normal', s2):.3f}  "
      + "  ".join(f"{k}:{v}" for k, v in caught(win.attack, s2, budget).items()))
