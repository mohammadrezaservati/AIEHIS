# AIEHIS

**A Secure and Scalable ECC-Based Authentication Protocol for Healthcare IoT**

AIEHIS is an elliptic-curve cryptography (ECC) protocol for mutual
authentication and session-key agreement in healthcare IoT. It binds a
user-derived identifier to the intended IoT device in the authentication
request. The protocol also uses server-side credential versioning to
support password and biometric updates and credential revocation.

This repository contains the Python prototype, the benchmark script,
and the Tamarin models used in the study. The manuscript also reports
a Scyther analysis and a Real-or-Random (RoR) analysis.

## Repository files

| File | Purpose |
| --- | --- |
| `aiehis_lab.py` | Python prototype for running the AIEHIS protocol. |
| `benchmark_aiehis.py` | Script for benchmarking the Python prototype. |
| `AIEHIS.spthy` | Base Tamarin specification of the authentication phase. |
| `AIEHIS_Direct_Split_Test.spthy` | Tamarin model used to verify executability under direct message delivery. |
| `AIEHIS_Direct_Split.log` | Output from the first successful Tamarin run. |
| `AIEHIS_Public_Split.spthy` | Public-channel Tamarin model. Its executability analysis remained inconclusive within the available time and memory limits. |

## Run the prototype and benchmark

The prototype was developed using Python 3.12. Run the following commands
from the repository directory:

```bash
python aiehis_lab.py
python benchmark_aiehis.py
```

## Reproduce the Tamarin check

The reported check used Tamarin Prover 1.11.0 with Maude 2.7.1.



## Tamarin verification figures

### Direct-delivery model

Tamarin verified that the user and the IoT device can derive the same
session key in a complete execution under direct message delivery.

![Original terminal output for the verified executability lemma](figures/tamarin-terminal-output.png)

[Formatted view of the lemma and verification result](figures/tamarin-executability-summary.png)

### Public-channel model

The figure shows an intermediate proof step in Tamarin's browser
interface. The public-channel analysis remained inconclusive.

![Intermediate proof step for the public-channel model](figures/tamarin-public-channel-interactive.png)


```bash
tamarin-prover --prove=executable AIEHIS_Direct_Split_Test.spthy
```

Tamarin verified the `executable` lemma in eight proof steps. The witness
shows a complete four-message run under direct message delivery in which
the user and the IoT device derive the same session key.
