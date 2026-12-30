#!/usr/bin/env bash
# Post-lock probe: releases on lines created after the last fix (bench/build_late.py), all safe.
set -u
M0=scripts
T0=oracles/linesig_relaxed
N12=oracles/fade  # content-only results are identical to tag locked-n12
ev() { python -I bench/evaluate.py --workers 6 "$@"; }
ev --split late --oracle "$N12" --full --out bench/out/late_n12.json
ev --split late --oracle "$M0"  --out bench/out/late_m0.json
ev --split late --oracle "$T0"  --out bench/out/late_t0.json
ev --split late --oracle "$M0"  --method redebug --out bench/out/late_redebug.json
ev --split late --oracle "$M0"  --method pareco  --out bench/out/late_pareco.json
ev --split late --oracle "$N12" --full --mode full --out bench/out/late_n12_fullmode.json
ev --split late --oracle "$M0"  --mode full --out bench/out/late_m0_fullmode.json
echo LATE_DONE
