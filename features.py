"""Turn raw flows into one row per (source host, 15-minute window).

Most attacks are invisible flow by flow (one port-scan probe looks like a tiny normal
connection); they show up as a *pattern* across a host's flows in a short window.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

FEATURES = ["flows", "distinct_dsts", "distinct_ports", "failed_share", "log_bytes_out", "mean_duration",
            "rare_dst_share", "gap_cv", "night"]


def flow_features(flows: pd.DataFrame) -> pd.DataFrame:
    """Per-flow features, for the 'score each connection on its own' baseline."""
    return pd.DataFrame({
        "log_bytes_out": np.log1p(flows["bytes_out"]), "log_bytes_in": np.log1p(flows["bytes_in"]),
        "duration_s": flows["duration_s"], "dst_port": flows["dst_port"], "failed": flows["failed"].astype(int),
        "hour": flows["ts"].dt.hour,
    })


def window_features(flows: pd.DataFrame, window: str = "15min") -> pd.DataFrame:
    f = flows.copy()
    f["window"] = f["ts"].dt.floor(window)
    # how many distinct internal hosts talk to each destination: one host's private destination is suspicious
    dst_popularity = f.groupby("dst")["src"].nunique()
    f["rare_dst"] = f["dst"].map(dst_popularity) <= 2
    f = f.sort_values(["src", "ts"])
    f["gap"] = f.groupby(["src", "window"])["ts"].diff().dt.total_seconds()

    g = f.groupby(["src", "window"])
    out = pd.DataFrame({
        "flows": g.size(),
        "distinct_dsts": g["dst"].nunique(),
        "distinct_ports": g["dst_port"].nunique(),
        "failed_share": g["failed"].mean(),
        "log_bytes_out": np.log1p(g["bytes_out"].sum()),
        "mean_duration": g["duration_s"].mean(),
        "rare_dst_share": g["rare_dst"].mean(),
        # coefficient of variation of time between connections: ~0 means machine-regular (beaconing)
        "gap_cv": (g["gap"].std() / g["gap"].mean()).fillna(1.0).clip(0, 5),
        "attack": g["attack"].agg(lambda s: next((a for a in s if a != "normal"), "normal")),
    }).reset_index()
    out["night"] = out["window"].dt.hour.isin(range(0, 6)).astype(int)
    return out
