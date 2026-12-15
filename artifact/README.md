# Transmission Budgets and Waiting Times for Hiding Sensor Activity Before a Handoff

Numerical artifact for the 10+4 version, 15 December 2026. The [revised snapshot](sources.sha256) and [original snapshot](sources-original.sha256) share all five numerical tables. The source check accepts either complete set of four fingerprints and rejects a mixture. All five tables, the numerical labels of Fig. 1, the finite examples and the byte experiment run offline. The manuscript, event logs, original simulator and an installation of TeX are unnecessary.

## Quick start

From the directory containing the extracted `artifact` folder, run the following command with **CPython 3.12.3 and NumPy 2.5.5**. The reference platform is Ubuntu 24.04 x86-64 with glibc 2.39. The checker requests the non-FMA glibc path for the byte model subprocess. See [floating-point replay](METHODS.md#floating-point-replay) before comparing raw digests on another platform. NumPy is the only dependency outside the standard library. The interpreter, packages and wheels are external. The command performs no installation or download.

```sh
python3 -IB artifact/check.py --out results
```

Choose a new results directory outside the package. Omit `--out results` for a read-only run. A successful full run ends with `PASS Tables I-V, Fig. 1, finite theorem examples and 24 byte-model hashes.` A failed check exits nonzero. Use assertions throughout. Optimized Python is rejected.

For a machine with just the standard library, the next command reconstructs all five tables, the figure values and finite examples. It skips only the Gaussian byte reconstruction in the main calculation.

```sh
python3 -IBS artifact/check.py --tables-only
```

To check the file inventory separately, use `python3 -IBS artifact/check.py --inventory`. Every run also verifies the SHA-256 manifest and the set of regular files, ignoring Python bytecode cache directories. These checks detect changes relative to the manifest. They do not authenticate the publisher.

## Reading the results

| Calculation | Outputs in the results directory | Checks |
|---|---|---|
| Theorems and examples | `theorems.txt`, `timer_optima.csv` | Thresholds, triples, control, independent windows, finite gap optimization |
| I | `table_I.csv`, `padded.csv`, `full_inputs.csv`, `realizations.csv`, `switches.csv` | Six rows. All 529 model inputs, 10 and 20 labels, FIFO, prefix consistency, service, privacy |
| II and Fig. 1 | `table_II_grid.csv`, `table_II.csv`, `cap_bounds.csv`, `flexible.csv`, `repair.csv`, `figure_1.csv` | Six rows with three cap pairs each, phase counts, repairs and plotted values |
| III | `table_III.csv`, `orders.csv`, `ned_bi.csv`, `binary0_bt.csv` through `binary7_bt.csv` | Sixteen rules including padded control and Full cap |
| IV and V | `table_IV.csv`, `table_V.csv`, `offsets.csv`, `replay.csv` | Four rows each. Both selections at all six offsets, loss quantiles, cost per report and per extra start |
| Supplement III | `batches_by.csv`, `direct_by.csv` | SHA-256 for each of 24 blocks and their concatenation, trial counts and first-slot event bounds |

Files named `*_values.csv` preserve the unrounded computed values for the corresponding display files. Exact ratios can appear as fractions. Table I uses percent accuracy. Table III uses probabilities for TV and the printed percentages or fractions for violations. A dash means no reported wait. Table V separates the two endpoints of the Worse range. In IV and V, P selects pairs, V adds singletons, and Worse is in percentage points. The `reference` directory holds comparison targets. The checker uses their precision and tests every strict bound. Exact quantities must agree. Absolute tolerances are 1e-11 for binary path controls, 1e-14 for Gaussian event bounds and 1e-10 for resampling summaries. Floating-point platforms may differ. Byte digests must match exactly.

## Additional checks with local inputs

These checks are separate from the self-contained run. Replace the example directories with local paths.

```sh
python3 -IBS artifact/check.py --inventory --tex manuscript
python3 -IB artifact/check.py --raw raw
```

The first command checks the source digests of `paper.tex`, `supplement.tex`, `choice.tex` and `IEEEtran.cls`, transcribed table values, figure labels and policy parameters. The second reads only the two locally supplied v1 ZIPs described in [DATA.md](DATA.md) as external data. It reconstructs the matrices from event times and checks the additional cluster, clock and event-matching analyses. It writes no files. The full CASAS scan processes about 189 million rows.

[Methods](METHODS.md) gives the finite algorithms and byte layout. [Data and privacy](DATA.md) defines the aggregate matrices and explains how the conditional quantiles are certified. [Credits and rights](NOTICE.md) records attribution, transformations and the scope of licensing information.

These are computations under a slotted service model. They establish no device performance, link timing or energy measurements. Policy masks and fitted rates are inputs. Discovery, refitting, unrestricted optimality at full expenditure and formal verification of the general proofs are outside the checks.
