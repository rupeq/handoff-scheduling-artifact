# Transmission Budgets and Waiting Times for Hiding Sensor Activity Before a Handoff
[Download the v1.1.1 archive](https://github.com/rupeq/handoff-scheduling-artifact/releases/tag/v1.1.1) · [Numerical methods](artifact/METHODS.md) · [Data attribution](artifact/NOTICE.md)

This repository contains the code and measurements for a study of slotted transmission schedules before a handoff. On a dedicated Ethernet link, Full cap reduced mean local waiting from 170.246 to 160.508 ms per report relative to Padded control. Both policies used eight frames per window. This comparison covers all 496 arrival pairs and ten labels per policy. The hardware run tests local transmission timing. The privacy guarantee applies to the occupied-slot model.

Extract the ZIP and open a terminal in the folder containing this file. The checks run offline as an ordinary user. No network interface, clock adjustment, root privileges or original event logs are needed. Do not use Python optimization flags.

## Byte replay on Linux x86-64

The [v1.1.0 archive cited in the paper](https://github.com/rupeq/handoff-scheduling-artifact/releases/tag/v1.1.0) needs an explicit glibc setting on some CPUs. Run this from the extracted archive root with CPython 3.12.3 and NumPy 2.5.5.

```sh
GLIBC_TUNABLES=glibc.cpu.hwcaps=-FMA python3 -IB artifact/check.py
```

Starting with v1.1.1, the standard command sets this flag for the byte model subprocess on Linux x86-64. All numerical rules, data, seeds and reference hashes remain unchanged. See [the platform check](artifact/METHODS.md#floating-point-replay).

## Formal proofs

[Lean sources and verification instructions](https://github.com/rupeq/traffic-shaping-lean/tree/handoff-v1.0.0/handoff) cover the terminal-reserve game, the two thresholds for a one-start reduction, minimum idle traffic, optimal waiting at that minimum, and the uniform-pair timer. The finite checks include the two ten-label waiting totals. Trace analysis and Ethernet measurements are evaluated separately by the scripts below.

## Reproduce the results

On Linux with CPython 3.12.3 and NumPy 2.5.5, run

    sha256sum -c SHA256SUMS
    python3 -IBS hardware/recompute.py
    python3 -IB artifact/check.py

The hardware check uses only the standard library. It prints Tables SI and SII, verifies every recorded slot and recomputes the 5.72% reduction from hardware timestamps. To omit only the Gaussian byte experiment when NumPy is unavailable, use python3 -IBS artifact/check.py --tables-only for the last command. See artifact/README.md for CSV export and optional original-trace checks. The SHA-256 manifest checks integrity relative to this copy.

* artifact/ contains the finite examples, Fig. 1, Tables I–V and the byte reconstruction. The 24 seed-specific array digests are in artifact/reference/batches_by.csv. The aggregate inputs in artifact/data/casas.csv and winter.csv support replay and cluster resampling. See artifact/DATA.md and artifact/NOTICE.md for provenance, scope and attribution. Raw household event logs are excluded.
* hardware/ contains the timing data and sender sources described below. Paper Section VI and Supplement Section V use only the last run. The hardware checks run independently of Lean.

## Acquisition history

All three starts occurred on 15 December 2026 (UTC+3). See hardware/attempts.txt for terminal log excerpts. Each numbered line gives completed windows, policy, label, slot pair, cumulative frames and host log time in ns. The host log clock is not the timing clock.

| Start | Configuration | Outcome | Included windows |
|---|---|---|---|
| 00:06:36 | CPU 13, ordinary scheduling | 720 complete, then a late pre-send check in window 721 | 0 |
| 00:56:36 | Isolated core 7/23, CPU 7, SCHED_RR 10 | Resumed at window 721. Manually stopped after 73 complete windows, 72 in paired checkpoints | 0 |
| 01:00:52 | Same isolated configuration, new run from window 1 | 9920 complete, post-run verification passed | 9920 |

Numbers above are one-based. The first attempt aborted before sending a frame because the pre-send clock reading was at least 2 ms into its slot. That is a protocol failure, not evidence that the slot deadline was missed. Admission after 199500 ns or transmission at or after 2000000 ns from the respective slot edge also aborts the acquisition. Every window of the last run is present, in order, without replacement. Pilot data are excluded. The two policies were evaluated once per pair and label. This is not a reliability study.

## Measurement records and audit limits

* hardware/raw/plan.json is the original ordered schedule of pair, label and policy. P means Padded control and F means Full cap. The code regenerates the ordering with seed 151226.
* hardware/raw/events.jsonl.gz is the losslessly compressed original 317440-row event log. Its uncompressed SHA-256 is 832fec90bda569f2ea34484e2bcc28a339869c2ecaaeff8d7eecdadca7c86228. Windows, slots, frame indices and labels start at zero. Each edge is a slot opening on the TX hardware clock. An arrival has pipe release, write completion, read completion r and post-admission a in ns. For a transmitted frame, src indexes its arrival slot in the same window, or is negative for padding. The pair (window, src) identifies a real report. Look up its arrival edge e in the source row. The tx field is x. The recomputation ignores precomputed service summaries.
* hardware/raw/stamps.csv.gz contains one row per matched frame. tx_raw and rx_raw are the exact 16-byte raw hardware fields exported as hex from the two Linux socket timestamp control messages. Decode each as two little-endian signed 64-bit integers (seconds, nanoseconds). The export compared the two 190-byte frames for equality before hashing the 176 bytes after the Ethernet header. Only TX readings enter waiting times. RX readings are on a separate clock.
* hardware/sender/ is an inspection copy of the acquisition code. The policy dry run and seeded plan execute offline. The live entry point is disabled, interface names and MACs are placeholders, imports and fixture paths are local, and local48.py contains the timing helper and its integer validator. Historical launch scripts are inert text, not portable installation scripts. The original host used Python 3.13.5. The host verified frame equality and authenticated payloads. The review export excludes keys, frame bytes and device inventories, so it cannot independently repeat payload authentication.
* hardware/expected.csv is the original reference fixture. Only the two-report P and F rows are used. The offline check regenerates each decision, matches starts and report identities, and computes x minus a, x minus e, and the admission sensitivity bounds. The estimated saving is the difference of the two policy means. The sensitivity interval is neither a calibration certificate nor a confidence interval.
