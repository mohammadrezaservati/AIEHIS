# AIEHIS

**A Secure and Scalable ECC-Based Authentication Protocol for Healthcare IoT**

AIEHIS is an elliptic-curve cryptography (ECC) protocol for mutual
authentication and session-key agreement in healthcare IoT. It binds a
user-derived identifier to the intended IoT device in the authentication
request. The protocol uses server-side credential versioning to support
password and biometric updates and credential revocation.

This repository contains the Python prototype, the benchmark script,
and selected outputs from the Tamarin analysis. The manuscript also
reports a Scyther analysis and a Real-or-Random (RoR) analysis.

## Repository files

| File | Purpose |
| --- | --- |
| [`aiehis_lab.py`](./aiehis_lab.py) | Python prototype of the AIEHIS protocol. |
| [`benchmark_aiehis.py`](./benchmark_aiehis.py) | Script for benchmarking the prototype. |
| [`AIEHIS_Direct_Split.log`](./AIEHIS_Direct_Split.log) | Log of the first successful Tamarin run under direct message delivery. |
| [`Result tamarin.PNG`](./Result%20tamarin.PNG) | Original terminal output from the 15.55-second Tamarin rerun. |
| [`combine.png`](./combine.png) | Formatted view of the executability lemma and its verification result. |
| [`tamarin.PNG`](./tamarin.PNG) | Intermediate proof step for the public-channel model in Tamarin's browser interface. |

## Run the prototype and benchmark

The prototype was developed using Python 3.12. From the repository
directory, run the prototype with:

```bash
python aiehis_lab.py
```

Run the benchmark with:

```bash
python benchmark_aiehis.py
```

## AIEHIS storage cost

| Protocol | User (bits) | Hospital server (bits) | IoT device (bits) | Total (bits) |
| --- | ---: | ---: | ---: | ---: |
| **AIEHIS** | 1120 | 514 | 320 | **1954** |

## Formal analysis

<details>
<summary>Scyther analysis</summary>

The manuscript reports a bounded Scyther analysis of the AIEHIS
authentication model. Scyther found one trace pattern for the initial
user message. Within the search bounds, it found no trace patterns
reaching the end of the three roles. The `autoverify` results apply
to the automatically generated claims within the configured search
bounds.

</details>

<details>
<summary>Tamarin analysis and figures</summary>

The verification used Tamarin Prover 1.11.0 with Maude 2.7.1.
Tamarin verified the `executable` lemma in eight proof steps under
direct message delivery. The witness shows a complete four-message
run in which the user and the IoT device derive the same session key.

To reproduce the check, run the following command from the directory
containing `AIEHIS_Direct_Split_Test.spthy`:

```bash
tamarin-prover --prove=executable AIEHIS_Direct_Split_Test.spthy
```

### Direct-delivery model

![Original Tamarin terminal output](./Result%20tamarin.PNG)

*Original terminal output from the 15.55-second rerun.*

![Formatted AIEHIS executability lemma and verification result](./combine.png)

*The same session-key variable `sk` appears in the `DeviceSent` and
`UserAccepted` events.*

### Public-channel model

![Intermediate proof step for the AIEHIS public-channel model](./tamarin.PNG)

*An intermediate proof step in Tamarin's browser interface. The
public-channel analysis remained inconclusive within the available
time and memory limits.*

</details>
