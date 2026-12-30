# Protocol amendment S2 — post-lock probes for reviewer concerns (16/10/2026)

Written before any S2 experiment is run. S1 and the locked oracle (`locked-n12`) are unchanged.
The sealed final split is **not** re-run.

## What stays frozen

- The content-only algorithm of FADE (`locked-n12`). Every content-only number on dev, devx, gate,
  final, *_syn, preintro and late stays as reported.
- Splits, labels, baselines and metrics (C, W, coverage, precision; cluster bootstrap B = 10,000).

## Concerns addressed

| ID | Concern | Experiment |
| --- | --- | --- |
| R1 | Real-fork labels come from LLM reviewers only | E3 identity labels (no LLM); E4 human packet |
| R2 | FADE = LineSig on the 32 unbiased real pairs | E3 evaluation on identity-labelled real forks |
| R3 | GO-2025-3516: a fork that dropped a fix is called PATCHED | E2 dropped-fix rule (deployment mode only) |
| R4 | Synthetic suite shares the backport rule with the oracle | E1 independent synthetic suite and perturbations |
| R5 | BlockScope not run | E5 artifact check, run or documented reason |

## E1 — independent synthetic suite (descriptive, all methods, content-only)

- Source: final-split advisories with a database-listed fix commit. Fix = the listed fix commit(s)
  only (non-test .go), applied to P / reverted from F with `git apply` (-C3, then -C1). No window
  search and no 50% backport rule. Parentless commits, fixed author/date.
- Perturbations of every base item (BACKPORT and REVERT): `fmt` (comments and blank lines inserted
  inside touched functions), `move` (each touched function moved to a new file of the same package),
  `rename` (one local identifier inside touched functions renamed consistently).
- Report C and W per perturbation and method. Expected: W of FADE stays ≤ 2% on every variant;
  any perturbation that makes a method err is reported as a limitation, not tuned away.

## E2 — dropped-fix rule

- Rule: when history evidence concludes PATCHED/LIKELY_PATCHED, also run the content-only oracle on
  the fork commit and on its ancestry base. Fork content UNPATCHED/PARTIAL/LIKELY_UNPATCHED while
  base content is PATCHED → the fork dropped the fix → report the fork's content verdict.
  Content-only mode never reaches this step, so content-only results cannot change.
- Development data (already seen, disclosed): the 22 history/content conflicts of the real-fork set.
- New test data: DROP forks = child commits (real parent L) of late-probe releases L whose history
  contains the fix, with only the fix reverted (truth vuln); the late releases themselves are the
  SAFE controls (deployment mode).
- Adopt into FADE only if: (a) DROP recall > 0 and (b) deployment-mode W on the 733 late releases
  rises by at most 1 point and (c) precision on the 80 reviewed real pairs does not decrease.
  Otherwise the rule is reported as a negative result and FADE stays `locked-n12`.

## E3 — identity labels on real forks (no LLM)

- For a real pair (fork commit c, advisory a), S = non-test .go files changed by a's fix commits.
  If the blob IDs of S at c equal those at an upstream tag r (any line), label(c) = vuln when
  r ∈ [introduced, fixed) of a, safe when r is at or after the fix on its line. Tags before the
  recorded introduction give no label (preintro showed `introduced` can be late).
- Report agreement of LLM labels with identity labels on the 80 reviewed pairs, and every method
  (deployment mode) on all identity-labelled real pairs. Identity-labelled forks are the stratum
  whose fix files equal an upstream release; the remaining stratum keeps LLM labels.

## E4 — human packet

Blind packets for 40 stratified real pairs plus an answer sheet and an agreement script. Results
are reported only if humans fill them in.

## Amendment S2a (written after E2 on the late-based sets, before any test below is run)

Observation on the late-based sets (now development data for the rule): the registered rule caught 77/77
DROP forks, all with a decisive fork verdict UNPATCHED, but flagged 49/282 KEEP-move forks (safe forks
that moved the fix's functions to another file); 43 of the 49 had only a weak fork verdict
(LIKELY_UNPATCHED 30, PARTIAL 13).

Change: the rule distrusts history only when the fork's content verdict is the decisive UNPATCHED
(flag `dropfix_strict`, default on; the registered rule is `dropfix_strict=0`).

Test on new data: DROP / KEEP-fmt / KEEP-move children built the same way from the post-fix releases of
the final split (truth safe, history contains the fix), which were never evaluated in deployment mode.
Both rule variants and the locked oracle are reported. The strict rule replaces the registered rule in
FADE only if, on the new sets, its DROP recall is within 5 points of the registered rule and its
KEEP-move W is lower; otherwise the registered rule stays and the strict one is reported as rejected.
