#!/usr/bin/env bash
# Post-lock, descriptive only: leave-one-out ablation of locked-n12 on the final splits.
bash bench/run_ablation.sh oracles/fade final_abl_n12 final final_syn
echo FINAL_ABL_DONE
