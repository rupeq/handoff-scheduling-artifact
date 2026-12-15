# Numerical methods

## Slot model and finite examples

In the base model there are 32 slots, at most two arrivals at distinct slots and at most eight starts. Arrivals precede the decision. A real start serves one report by the end of slot min(a+8,31) for arrival a. Unused service opportunities may be padded. The observer sees the final word of occupied slots. Case 0 is silence, cases 1 through 32 are singletons and the remaining 496 are distinct increasing pairs in lexicographic order. Mean pair waiting time divides total slot-index delay by 992 reports per realization.

`math/verify.py` enumerates offline deletions and deletions protecting the terminal reserve for (H,m,D) equal to (32,2,8), (18,3,4) and (10,3,4). The causal rule repairs at the first missed deadline. The script compares the probability of infeasibility with TV and checks causal prefixes. The printed output must match `math/expected.txt` byte for byte.

For (16,3,4) and eight ticks it compares FIFO with Hall's subset conditions on 12,870 calendars and 697 inputs including zero-weight inputs. It checks ordered assignments for the 105 universal calendars. The objective for the half-uniform, half-early mixture is (A+10C)/3360, using sums of waits on 560 triples and 56 early triples. Independent minimum-idle windows use TV equal to one minus the product of common masses for a fixed active sequence versus silence.

For every n from 3 to 40, `src/caps.py` separately minimizes the gap cost at H=10n+2. With the final gap fixed at 1, a state records total length and last gap g. Appending h costs g(g−1)(H−1+h)/2 with positive gaps satisfying g+h ≤ 10. Only the cheapest prefix reaching a state is needed. The terminal cost uses h=1. The minimum, the explicit timer cost and the polynomial in the paper must coincide. These checks cover finite instances.

## Tables I and II

The low bit of each hexadecimal word in `data/policies.json` represents slot 0. For Full cap draw a uniform label at the start of the window. Labels 0–9 use their own words. When there are 20 labels the extra ten stay on word 4. For the first arrival a before slot 30, the digit at index a in `first` selects the label that serves immediately and fills unused slots when the remaining quota binds. With first arrival 5, 9 or 10, the second arrival b can move another label onto word 5. This happens for label 8 through b=17 (requiring b≥14 if a=5), label 7 at b=18 through 21 and label 6 at b=22 through 25. For (9,10), label 5 already served at 9. The stored words agree before 10 and label 8 starts at 13 and 17.

`src/policy.py` checks the prefix before each last arrival against the input with that arrival removed. It recomputes FIFO service from each output. TV is the sum of absolute differences in output multiplicities divided by twice the number of labels. Labels with identical outputs count with multiplicity. For Minimum idle there are N−1 copies of the timer T and one immediate branch. The padded control at N=10 fills the immediate branch to eight starts. Right-to-left filling is checked for prefix consistency and compared with the forward rule in the finite examples through their shared numerical targets.

For each horizon in II, lower bounds exclude the next smaller cap. At fixed positions a witness deletes d uniform prefix ticks out of 2n. Its failure probability is 1−C(2n−d,2)/C(2n,2) by testing a required pair. For flexible positions the checker evaluates the block bound, single deletions and three phase constructions. It checks all singleton and pair inputs, feasibility before repair, starts and service after repair. Figure 1 uses the 0.9 timer mixture at the original cap and early repair at the smaller cap. Waits are converted at 100 ms per slot.

## Table III

`src/service.py` reconstructs common tokens, cyclic rotations, 35 FIFO orders and the period-four failures. It draws the three 55 percent rows directly from the checked policies in Table I. For capped NED a dynamic program counts all C(30,6) drawings including nominal suffixes after repair. An independent interval count checks the failed mass.

`src/binary.py` evaluates each supplied rate vector with integer path multiplicities and a common probability denominator at each depth. Queue chooses a probability by post-arrival backlog and DPS by the arrival bit. The stored rate numerators use denominator 10¹². The free DPS refit uses p₀=3.7/(15+gamma) and p₁=gamma p₀. Pairs of output indices 0/1, 2/3, 4/5 and 6/7 correspond to stopped TV fits, unchanged free rates, free refits and stopped idle fits, with Queue first. Each prefix group contributes its positive active-minus-idle probability difference. Once stopped or fully served, suffixes have the same conditional laws. A binomial tail integrates any remaining sends. Miss includes lost and late reports. Costs include failed paths.

## NetShaper byte reconstruction

`src/byte_model.py` adds 128 bytes per arrival, clips post-arrival backlog plus Gaussian noise to [0,128] and keeps any residual backlog. Releases are continuous. Padding is the positive part of release minus backlog. Each trial has 32 decisions. The original loop skips its last input column. A trailing zero in that representation gives the same 32 decisions here. For scale index k=0,1,2 use standard deviation 32,64,128 bytes respectively and NumPy RandomState seed 1212000+100k+j for j=0,…,7. Generate one 16 by 529 normal array per slot.

Each SHA-256 input is a C-order little-endian float64 array of shape (2,16,529,32), indexing release then padding, replicate, case and slot. The concatenation uses increasing k then j. Its digest is in `reference/stream.sha256`. The external name replay.bin identifies the stream. No binary file is required. `reference/batches_by.csv` gives the 24 individual digest targets and counts.

Each scale has 63,488 pair trials. C counts trials with at least 256−1e−8 useful bytes released. W counts cleared trials with total release at most 1024 bytes and more than eight positive releases. W1 additionally requires at least nine releases of one byte or more. ninth_after counts W trials whose ninth positive release follows clearance. Late means the second arrival is at or after 30. The event lower bound is Φ(128/σ)−1/2 for the first-slot release indicator. Releases precede packetization. They cannot establish physical transmission counts.

## Floating-point replay

The reference run used Linux x86-64, glibc 2.39, CPython 3.12.3 and NumPy 2.5.5 on a virtual CPU without FMA. NumPy RandomState generates Gaussian samples using a logarithm. The glibc implementation selected at startup can round this operation differently depending on CPU features. Even one changed bit changes the digest.

In a controlled replay on the same installation with QEMU user mode 8.2.2 (CPU max), the first seed 1212000 gave `2a0bbb4464f65c9076bea1bacdf714644413f1605d64ca761922518f9c93ba4a`. With `GLIBC_TUNABLES=glibc.cpu.hwcaps=-FMA` it gave the original `07a0f91aeb4a4c5b169767e6930a366e2794b751c4302f759c85e0edc0cb0934`. For this seed, of 135,424 accepted polar draws, all logarithm inputs matched but 12 logarithms and six scale factors differed. Both scalar reconstructions reproduced their respective RandomState streams exactly.

Across all 24 blocks the unmasked run differed from the original simulator output in 237 of 13,000,704 binary64 values (maximum absolute difference 2.843 × 10⁻¹⁴ bytes, rounded up). All 168 counts agreed. The masked run matched all 24 digests and the concatenated stream. The original hashes remain mandatory. Other C libraries and architectures may differ. Use the reference platform for byte-level comparison.

To reproduce the byte check alone from the root of this release, run

```sh
GLIBC_TUNABLES=glibc.cpu.hwcaps=-FMA python3 -IB artifact/src/byte_model.py
```

For v1.1.0 apply the same environment setting to `python3 -IB artifact/check.py`. Changing it after Python starts is insufficient.
