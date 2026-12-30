#!/usr/bin/env bash
# Leave-one-out ablation of the locked candidate: each component switched off through its flag.
# usage: bash bench/run_ablation.sh <oracle scripts dir> <out prefix> <split...>
O="$1"; P="$2"; shift 2
for flag in own_line recover_fix hunk_votes fix_only_sig symgate_r; do
  for s in "$@"; do
    python -I bench/evaluate.py --split "$s" --workers 4 --oracle "$O" --flags "$flag=0" \
      --out "bench/out/${P}_no-${flag}_${s}.json" | sed "s/^/[$flag $s] /"
  done
done
