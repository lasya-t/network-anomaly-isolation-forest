# Network Anomaly Detection with Isolation Forest

Unsupervised detection of attacks in network flow logs, judged the way a security team works: an analyst can review **50 alerts a day**, so the question is **which attacks show up in those 50**, not the overall score.

## Data

One week of synthetic flow records (178k) from 300 internal hosts. Workstations, servers and dev boxes each have their own traffic pattern, with office hours and quiet weekends. Four attacks are injected at known times:

| Attack | What it looks like |
|---|---|
| port scan | one host probes ~600 ports across many targets in 15 minutes, tiny failed connections |
| exfiltration | large uploads (20–60 MB each) to a rare external IP, at 2am, on two nights |
| brute force | 400 failed SSH logins against one server in 20 minutes |
| beaconing | malware calls home every 60 s for 6 hours: small, perfectly regular connections |

## Results (budget: 350 alerts for the week)

| Representation | Detector | PR-AUC | Port scan | Exfil | Brute force | Beaconing |
|---|---|---|---|---|---|---|
| each flow alone | isolation forest | **0.947** | ✓ | – | – | – |
| host × 15-min window | robust z-score | 0.152 | ✓ | ✓ | ✓ | – |
| host × 15-min window | local outlier factor | 0.208 | ✓ | ✓ | ✓ | ✓ |
| host × 15-min window | **isolation forest** | 0.370 | ✓ | ✓ | ✓ | ✓ |

### The highest score finds the fewest attacks

Scoring each connection on its own gets by far the best PR-AUC, and **all 350 alerts are malicious**, but **every one of them is the same port scan**. Its 600 probes fill the whole alert queue, and the exfiltration, brute force and beaconing are never seen. That's alert fatigue in one table. PR-AUC counts malicious *rows*; the analyst cares about distinct *incidents*.

Grouping each host's flows into 15-minute windows turns 600 probes into 2 alerts and leaves room for everything else. Isolation Forest then finds **34 of the 38 attack windows** within budget, covering all four attack types.

### Features matter more than the model

Two "behaviour" features carry the stealthy attacks:
- **rare destination share**: the share of a host's connections going to destinations that almost no other internal host talks to
- **timing regularity**: the coefficient of variation of the time between connections. About 0 means machine-regular, which is the signature of beaconing.

Without them, Isolation Forest's PR-AUC drops from 0.370 to 0.143 and **beaconing disappears** from the alerts. Each beacon is a tiny, normal-looking connection; only the regular rhythm and the private destination give it away.

### Every alert comes with a reason

```
Tue 14:15 10.0.0.40  [port_scan  ] flows=200 (typical 2); distinct_ports=195 (typical 2); distinct_dsts=145 (typical 2)
Thu 21:15 10.0.1.250 [brute_force] flows=300 (typical 2); log_bytes_out=12.51 (typical 8.75); mean_duration=0.40 (typical 3.35)
Sun 05:00 10.0.1.25  [normal     ] mean_duration=32.16 (typical 3.35); ...      <- a false alarm, and you can see why
```

## How to run

```bash
pip install -r requirements.txt
python study.py     # ~30 seconds
pytest
```

## Next steps
- Collapse alerts per host per day before ranking, to reduce duplicates further
- Train separate baselines per host role (servers behave differently from workstations)
