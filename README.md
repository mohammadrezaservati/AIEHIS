# AIEHIS

**A Secure and Scalable ECC-Based Authentication Protocol for Healthcare IoT**

AIEHIS is an elliptic-curve cryptography (ECC) protocol for mutual
authentication and session-key agreement in healthcare IoT. It binds a
user-derived identifier to the intended IoT device in the authentication
request. The protocol uses server-side credential versioning to support
password and biometric updates and credential revocation.

This repository contains the Python prototype, the benchmark script,
and the Tamarin models used in the study. The manuscript also reports
a Scyther analysis and a Real-or-Random (RoR) analysis.

## Repository files

| File | Purpose |
| --- | --- |
| `aiehis_lab.py` | Python prototype for running the AIEHIS protocol. |
| `benchmark_aiehis.py` | Script for benchmarking the Python prototype. |
| `AIEHIS.spthy` | Base Tamarin model of the authentication phase. |
| `AIEHIS_Direct_Split_Test.spthy` | Tamarin model used to verify executability under direct message delivery. |
| `AIEHIS_Direct_Split.log` | Log of the first successful Tamarin run. |
| `AIEHIS_Public_Split.spthy` | Tamarin model for the public-channel analysis. |
| `figures/` | Terminal output, a formatted verification summary, and a browser view of an intermediate proof step. |

## Run the prototype and benchmark

The prototype was developed using Python 3.12. From the repository
directory, run:

```bash
python aiehis_lab.py
python benchmark_aiehis.py
```

## Reproduce the Tamarin check

The reported check used Tamarin Prover 1.11.0 with Maude 2.7.1.
From the repository directory, run:

```bash
tamarin-prover --prove=executable AIEHIS_Direct_Split_Test.spthy
```

Tamarin verified the `executable` lemma in eight proof steps. The
witness shows a complete four-message run under direct message
delivery in which the user and the IoT device derive the same
session key.

## Tamarin verification figures

### Direct-delivery model

![Original Tamarin terminal output showing the verified executability lemma](./figures/tamarin-terminal-output.png)

*Terminal output from the 15.55-second rerun.*

![Formatted executability lemma and verification result](./figures/tamarin-executability-summary.png)

*Formatted view of the lemma and its result. The same session-key
variable `sk` appears in the `DeviceSent` and `UserAccepted` events.*

### Public-channel model

![Intermediate proof step for the public-channel model in Tamarin](./figures/tamarin-public-channel-interactive.png)

*An intermediate proof step in Tamarin's browser interface. The
public-channel analysis remained inconclusive within the available
time and memory limits.*
