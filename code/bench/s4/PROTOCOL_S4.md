# S4: baseline completion (post-lock, descriptive)

Written on 2026-10-20, before any S4 code exists and before any S4 number is seen. S4 answers a
self-review of the paper draft: some baseline numbers that a reviewer will ask for are missing.

## What does not change

- FADE is not modified and not re-run on `final`. Its content oracle is the locked one
  (`oracles/fade` at `s2-probes`, step 2b strict). Every FADE number is read from the saved outputs
  (`bench/out/final_n12.json`, `final_syn_n12.json`, `final_syn2_n12.json`, `late_n12.json`,
  `late_n12_full.json`) or from the S2 real-pair outputs.
- The matching code of every baseline is unchanged. The only S4 change is which fix commits a baseline
  receives (Q1) or on which pairs it runs (Q2).
- Baselines were never tuned on any split, so running them again on `final` leaks nothing into FADE.
- S4 has no acceptance rule. Every number is reported whatever its direction.

## Q1. Anchor parity on the release benchmark

Today PaReco-style, ReDeBug and the BlockScope adapter take only the advisory's database-listed fix
commits, while FADE also recovers fix commits from explicit references (Table 3: -8.3 points without
recovery). Q1 separates input (anchors) from matching.

Anchor sets, computed per item with the locked FADE oracle's own functions and stored in
`bench/s4/out/anchors_<split>.json`:

| Name | Fix commits given to the baseline |
| --- | --- |
| `adv` | the database-listed FIX commits (current setting) |
| `fade` | `adv`; if empty, FADE's `recover_fix_commits` on the item's release-line window P..F (same rule, same window as FADE) |
| `line` | FADE's release-line commits (`line_commits` on P..F: the fix and its backports on that line) when non-empty, else `fade` |

`line` gives a baseline FADE's full reference choice, so FADE versus `line` compares matching only.
FADE's package-window fallback (31 final pairs) has no counterpart in the baselines; it stays a FADE
component and is reported as such.

Sanity check, before any `fade` or `line` run: the `adv` run must reproduce
`bench/out/pareco_final.json` and `bench/out/final_redebug.json` item by item. If it does not, S4
stops and the difference is reported.

Runs: PaReco-style and ReDeBug with `adv`, `fade`, `line` on `final`, `final_syn`, `final_syn2` and
`late` (content-only); the BlockScope adapter with `fade` and `line` on `final` and `final_syn`.

Report: C, W, coverage, precision, TP/FP/TN/FN. For FADE against each `fade`/`line` baseline on
`final`: paired dC with a 95% cluster-bootstrap interval (`bench/compare.py`, B = 10,000, seed
20261010) and a Wilcoxon signed-rank test over per-cluster correct fractions, Holm-corrected within
the S4 family.

## Q2. PaReco-style on real forks

The real-fork comparison has no PaReco-style row. Run PaReco-style (`adv` and `fade` anchors) on the
223 identity-labelled pairs and on the 80 reviewed pairs. Labels: identity labels as in S2; the
reviewed pairs use the audited labels of 2026-10-17 (`final_labels.json`, UNCLEAR excluded), exactly as
`recompute.py` does. Report C, W, precision, recall, F1, and the round-2 subset.

## Q3. Deployment mode on late releases (no new runs)

From the saved per-item outputs, report C and W of FADE (`late_n12_full.json`; step 2b changes no
late verdict, S2) and of LineSig (`late_m0_fullmode.json`), overall and without the items decided by
the database-range fallback (the base outside every affected range), whose rule also produces the
labels.

## Q4. Binary reports (no new runs)

From `data_v3/derived`, split the 23 SYMBOL reports into function-level matches and package-level
matches (advisory lists no symbols), and count how many of the 30 reports concern a (fork, advisory)
pair that carries an identity or audited LLM label, with agreement.

## Outputs

Per-item outputs of benchmark splits go to `bench/s4/out/` (no chain names). Real-pair outputs name
forks and go to `data/derived/s4_*` of the main checkout (never committed). Aggregates go to
`bench/s4/results_s4.json` and `bench/s4/RESULTS_S4.md`.

## Amendment S4a (2026-10-20, after the Q1 and Q2 results were seen)

Q2 found that 10 of PaReco-style's 11 false alarms on identity pairs come from one advisory whose
fix commit lies on another release line. Q1 showed that the `line` anchors matter for PaReco-style
on `final`. Q2 is therefore extended with PaReco-style on the `line` anchors. The extension gives the
baseline FADE's full reference choice; it is reported next to the registered `adv` and `fade` rows and
marked as an amendment.
