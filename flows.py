"""One week of synthetic network flow records from 300 internal hosts, with labelled attacks.

Normal traffic follows office hours and each host's role (workstation, server, dev box).
Attacks, injected at known times and hosts:
    port_scan     one host touches hundreds of ports on many targets with tiny packets
    exfiltration  a host sends unusually large amounts of data to a rare external IP at night
    brute_force   many short, failed SSH connections against one server
    beaconing     malware calling home every 60s with small, regular connections
"""
from __future__ import annotations

import numpy as np
import pandas as pd

ROLES = {"workstation": 0.75, "server": 0.10, "dev": 0.15}
COMMON_PORTS = [443, 80, 53, 22, 3306, 8080, 445, 25]


def make_flows(n_hosts=300, days=7, seed=0) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    hosts = [f"10.0.{h // 256}.{h % 256}" for h in range(n_hosts)]
    roles = rng.choice(list(ROLES), n_hosts, p=list(ROLES.values()))
    start = pd.Timestamp("2025-10-06")
    frames = []
    for h, role in zip(hosts, roles):
        base = {"workstation": 60, "server": 300, "dev": 120}[role]
        for d in range(days):
            weekend = d >= 5
            hours = rng.integers(8, 19, int(base * (0.2 if weekend and role != "server" else 1) * rng.uniform(0.7, 1.3)))
            if role == "server":
                hours = rng.integers(0, 24, len(hours))
            ts = start + pd.to_timedelta(d, "D") + pd.to_timedelta(hours, "h") + pd.to_timedelta(rng.integers(0, 3600, len(hours)), "s")
            n = len(ts)
            frames.append(pd.DataFrame({
                "ts": ts, "src": h, "role": role,
                "dst": [f"52.{rng.integers(0, 40)}.{rng.integers(0, 4)}.{rng.integers(1, 20)}" for _ in range(n)],
                "dst_port": rng.choice(COMMON_PORTS, n, p=[0.55, 0.12, 0.15, 0.05, 0.04, 0.04, 0.03, 0.02]),
                "bytes_out": np.round(rng.lognormal(7.5 if role != "server" else 9, 1.0, n)),
                "bytes_in": np.round(rng.lognormal(9.5, 1.2, n)),
                "duration_s": np.round(rng.lognormal(1.0, 1.0, n), 2),
                "failed": rng.random(n) < 0.01, "attack": "normal",
            }))
    df = pd.concat(frames, ignore_index=True)
    attacks = _inject(rng, hosts, roles, start)
    return pd.concat([df, attacks], ignore_index=True).sort_values("ts", ignore_index=True)


def _inject(rng, hosts, roles, start):
    ws = [h for h, r in zip(hosts, roles) if r == "workstation"]
    srv = [h for h, r in zip(hosts, roles) if r == "server"]
    rows = []

    def add(ts, src, dst, port, bo, bi, dur, failed, kind):
        rows.append(dict(ts=ts, src=src, role="?", dst=dst, dst_port=port, bytes_out=bo, bytes_in=bi,
                         duration_s=dur, failed=failed, attack=kind))

    # port scan: 1 host, 15 minutes, 600 probes across many ports and internal targets
    h, t0 = rng.choice(ws), start + pd.Timedelta("1D 14:05:00")
    for i in range(600):
        add(t0 + pd.Timedelta(seconds=i * 1.5), h, f"10.0.0.{rng.integers(1, 255)}", int(rng.integers(1, 10000)),
            60, 0, 0.01, True, "port_scan")
    # exfiltration: 2 nights, large uploads to one rare external IP
    h = rng.choice(ws)
    for night in (2, 4):
        t0 = start + pd.Timedelta(days=night, hours=2)
        for i in range(25):
            add(t0 + pd.Timedelta(minutes=i * 3), h, "185.220.101.7", 443, float(rng.integers(2e7, 6e7)), 4000, 30.0,
                False, "exfiltration")
    # brute force: 400 failed ssh logins on a server in 20 minutes
    victim, attacker, t0 = rng.choice(srv), "10.0.1.250", start + pd.Timedelta("3D 21:10:00")
    for i in range(400):
        add(t0 + pd.Timedelta(seconds=i * 3), attacker, victim, 22, 900, 400, 0.4, True, "brute_force")
    # beaconing: every 60s for 6 hours, tiny and regular
    h, t0 = rng.choice(ws), start + pd.Timedelta("5D 01:00:00")
    for i in range(360):
        add(t0 + pd.Timedelta(seconds=60 * i), h, "45.9.148.22", 8443, 350, 200, 0.2, False, "beaconing")
    return pd.DataFrame(rows)
