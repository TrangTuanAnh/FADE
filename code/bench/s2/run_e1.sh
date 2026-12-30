#!/usr/bin/env bash
# E1 (S2): every method on the independent synthetic suite and its perturbations, content-only mode.
# usage: PROP_SCRATCH=... PROP_DATA=... bash bench/s2/run_e1.sh
set -u
cd "$(dirname "$0")/../.."
FADE=oracles/fade; T0=oracles/linesig_relaxed
for split in final_syn2 final_syn2_fmt final_syn2_move final_syn2_rename; do
  python -I bench/evaluate.py --split $split --method fade --oracle $FADE --out bench/out/${split}_n12.json &
  python -I bench/evaluate.py --split $split --method fade --oracle scripts --out bench/out/${split}_m0.json &
  python -I bench/evaluate.py --split $split --method fade --oracle $T0 --out bench/out/${split}_t0.json &
  python -I bench/evaluate.py --split $split --method pareco --out bench/out/${split}_pareco.json &
  python -I bench/evaluate.py --split $split --method redebug --out bench/out/${split}_redebug.json &
  wait
done
echo E1 done
