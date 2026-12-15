# Event replay and aggregate matrices

The matrices in [winter.csv](data/winter.csv) and [casas.csv](data/casas.csv) use the v1 sources credited under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) in [NOTICE.md](NOTICE.md). They contain pooled counts for two fixed policies. Each matrix has 12 rows, one for each combination of six offsets and two window sizes. Neither a row nor a column denotes a participant, home or channel.

## Deriving the inputs

The optional local check reads these ZIP files without extracting them. SHA-256 is checked before any member is parsed.

| Dataset | v1 file | SHA-256 |
|---|---|---|
| Winterberger | `event_data.zip` | `933462393e78ba69bd9e3d8c8b6ab2729151a77f0e968209cfb44cd46c6d4853` |
| CASAS | `rawdata.zip` | `cafa78ba7685322871f6786f55b016d9cccf848b6e06db6e216ac3292e6e73c2` |

Winterberger uses all 1,055,584 events with UTC timestamps on a millisecond grid. Channel keys are country, participant, room and sensor type. A participant within country defines a cluster. There are 167 channels in 46 clusters. CASAS scans all 49 files. Keep codes M followed by digits with ON/OFF or D followed by digits with OPEN/CLOSE/CLOSED. No further file exclusion applies. Of 189,307,925 lines, 94,443,189 passed, with 10,820 timestamps lacking fractional digits. Recorded clock fields are used without a time-zone shift. A channel combines file and code. There are 726 channels in 38 contributing files.

Sort each channel independently and retain duplicates. For integer microseconds t since 1970-01-01 and forward shift o in microseconds, the window is floor((t−o)/3200000). Its slot is floor(((t−o) mod 3200000)/100000). Regroup at each offset from scratch. At 50 ms the slot boundaries also change. The grids reuse the same data. The local scan counts the 32 singleton cases followed by 496 lexicographic pairs for each cluster in memory. Pairs occupy distinct slots and have no other event in the window. All other nonempty windows contribute only to coverage.

## What the public matrices encode

`src/project.py` enumerates service delays for all patterns, weights them by their frequencies, then pools over all clusters. A delay is a difference of slot indices. In comparisons on the same event, its position within the slot cancels.

| Column | Meaning |
|---|---|
| offset_ms, size | Grid shift in ms and number of reports per selected window, 1 or 2 |
| T_0 through T_7 | Report counts by delay under the deterministic timer, with the suffix giving the delay in slots |
| A10_0 through A10_7 | Report counts by delay summed over all ten equally likely Full cap labels |
| worse | Number of windows where Full cap strictly increases expected total waiting time relative to Minimum idle |
| blocks_ge_5 through blocks_ge_105 | Counts of affected windows reaching successive loss thresholds in ms per report, rounded up in blocks of 16 windows |

For an individual window w let Jw be the sum of timer delays and Aw the sum for all ten labels. The expected saving Gw in ms is 10(9Jw−Aw). The worse count uses Gw < 0. For these windows only, the loss equals −Gw/size. Each affected window has unit weight. All possible positive losses are multiples of 5 ms no greater than 105 ms, as checked by policy enumeration.

To compute the P selection use size 2. To compute V add both rows for the same offset. Sum T counts to obtain the number of reports R. For each size divide that row's report count by size to find the number of windows. Weight T and A10 counts by delay index before summing to get J and A. The A10 counts sum to 10R. The saved time G is 10(9J−A) ms. For P pair windows and S singletons the table columns use G/R, G/(0.6P+0.7S), and 100 times worse/(P+S). Adding E empty windows adds 0.8E to the second denominator. Gaps between logged events cannot determine E. Table IV uses zero offset. Table V uses all six means and the min and max of the six Worse percentages.

### Recovering conditional quantiles without exact rare counts

For each threshold d a stored block count b implies max(0,16b−15) ≤ count(loss ≥ d) ≤ 16b. The first threshold has exact count worse. For the pooled selection add the two lower bounds and the two upper bounds separately. With W affected windows, the pth percentile has descending rank W−ceil(pW/100)+1. Find the largest d whose lower bound reaches this rank, then repeat with the upper bound. The two thresholds must agree. Any ambiguity fails the check. This recovers the empirical inverse CDF at 50, 95, 99 and 100 percent for every selection and offset. The program also checks that the four values do not change across offsets in each row. This is deterministic coarsening with no random perturbation.

## Scope of verification

The public matrices allow exact recalculation of the printed comparison for these policies. They cannot reconstruct other schedules, dates, matched events, individual channel effects or cluster bootstrap samples. `--raw` separately rebuilds both matrices from the local ZIPs, recomputes all 96 order statistics before coarsening, checks complete event-index matches at +100 ms, and excludes entire selected windows touching a timestamp without fractional digits for the sensitivity check.

For each of 24 comparisons sort active cluster triples (R,J,A) in ascending order. Restart NumPy PCG64 at seed 12122026 and sample a 10000 by K array of uniform cluster indices with replacement, K equal to the number of active clusters. Sum within each draw and take the ratio of summed G to summed R. Check the 2.5th and 97.5th percentiles by linear interpolation. Independence of clusters is an assumption. Intervals condition on the chosen grid.

In the separate 35-order comparison the channel weight is its number of paired reports u. With s singleton reports, define j and v as sums of 35T−F35 on pairs and singletons respectively. The two weighted numerators sum j and u(j+v)/(u+s) across contributing channels. Multiply by 100/(35Σu) for ms per report. Sort channels by u, s, isolated pair difference, contention difference and singleton difference. Sort clusters by these ordered lists. Include channels with u=0 in sorting even though their estimation weight is zero. Resample only clusters contributing pairs and recompute the denominator in each paired draw.

## Disclosure limits

No individual frequency vectors, absolute times, channel names, row identifiers, per-home files or cross-grid linkage keys are supplied. In the source matrices every cluster vector was distinct. Exact positive delay and worse cells here draw on at least 17 Winterberger clusters or 28 CASAS files. Support counts distinct contributing clusters, not independent persons. One cluster can provide about 64.1 percent of an exact cell. Coarsening retains the presence of the maximum loss even where very few clusters contribute. Overlapping grids, side information, differences of totals and public source logs can still allow inferences. This is neither a formal anonymity guarantee nor a differential privacy mechanism. The observer model in the paper does not address disclosure of research data.
