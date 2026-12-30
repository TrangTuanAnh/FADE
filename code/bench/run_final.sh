#!/usr/bin/env bash
# The single evaluation of the sealed final split (after tag locked-n12).
set -u
M0=scripts
T0=oracles/linesig_relaxed
N12=oracles/fade  # content-only results are identical to tag locked-n12
ev() { python -I bench/evaluate.py --workers 6 "$@"; }
ev --split final     --oracle "$M0"  --out bench/out/final_m0.json
ev --split final_syn --oracle "$M0"  --out bench/out/final_syn_m0.json
ev --split final     --oracle "$M0"  --method redebug --out bench/out/final_redebug.json
ev --split final_syn --oracle "$M0"  --method redebug --out bench/out/final_syn_redebug.json
ev --split final     --oracle "$M0"  --method pareco  --out bench/out/pareco_final.json
ev --split final_syn --oracle "$M0"  --method pareco  --out bench/out/pareco_final_syn.json
ev --split final     --oracle "$T0"  --out bench/out/final_t0.json
ev --split final_syn --oracle "$T0"  --out bench/out/final_syn_t0.json
ev --split final     --oracle "$N12" --full --out bench/out/final_n12.json
ev --split final_syn --oracle "$N12" --full --out bench/out/final_syn_n12.json
ev --split final     --oracle "$M0"  --out bench/out/final_m0_rerun.json
echo FINAL_DONE
