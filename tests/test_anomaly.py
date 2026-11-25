import numpy as np
import pandas as pd

from detect import isolation_forest, robust_z_max
from features import FEATURES, window_features
from flows import make_flows


def small():
    return make_flows(n_hosts=80, days=7, seed=1)


def test_every_attack_type_is_injected():
    f = small()
    assert set(f.attack) == {"normal", "port_scan", "exfiltration", "brute_force", "beaconing"}


def test_window_features_capture_attack_patterns():
    w = window_features(small()).set_index("attack")
    assert w.loc["port_scan", "distinct_ports"].min() > 100
    assert (w.loc["brute_force", "failed_share"] == 1).all()
    assert w.loc["beaconing", "gap_cv"].max() < 0.1          # machine-regular timing
    assert w.loc["exfiltration", "log_bytes_out"].min() > 15


def test_isolation_forest_ranks_attack_windows_high():
    w = window_features(small())
    s = isolation_forest(w[FEATURES])
    top = w.iloc[np.argsort(s)[::-1][:150]]
    assert {"port_scan", "exfiltration", "brute_force", "beaconing"} <= set(top.attack)


def test_robust_z_on_constant_column_does_not_divide_by_zero():
    X = pd.DataFrame({"a": [1.0, 1.0, 1.0, 9.0], "b": [1.0, 2.0, 3.0, 4.0]})
    assert np.isfinite(robust_z_max(X)).all()
