"""Unsupervised detectors, all returning a score where higher = more anomalous."""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import RobustScaler


def isolation_forest(X: pd.DataFrame, seed: int = 0, n_estimators: int = 300) -> np.ndarray:
    m = IsolationForest(n_estimators=n_estimators, contamination="auto", random_state=seed, n_jobs=-1).fit(X)
    return -m.score_samples(X)


def lof(X: pd.DataFrame, k: int = 35) -> np.ndarray:
    Xs = RobustScaler().fit_transform(X)
    m = LocalOutlierFactor(n_neighbors=k).fit(Xs)
    return -m.negative_outlier_factor_


def robust_z_max(X: pd.DataFrame) -> np.ndarray:
    """Baseline: how many robust standard deviations the most extreme feature is from its median."""
    med = X.median()
    mad = (X - med).abs().median().replace(0, np.nan)
    z = ((X - med).abs() / (1.4826 * mad)).fillna(0)
    return z.max(axis=1).to_numpy()


def explain(X: pd.DataFrame, row: int, top: int = 3) -> list[str]:
    """Which features of this row are furthest from typical, in robust z units."""
    med, mad = X.median(), (X - X.median()).abs().median().replace(0, np.nan)
    z = ((X.iloc[row] - med) / (1.4826 * mad)).fillna(0)
    z = z.where(X.iloc[row] != med, 0)
    return [f"{c}={X.iloc[row][c]:.2f} (typical {med[c]:.2f})" for c in z.abs().sort_values(ascending=False).index[:top]]
