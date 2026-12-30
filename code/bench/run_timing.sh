#!/usr/bin/env bash
# Runtime / memory comparison on a quiet machine: warm cache, 6 workers, interleaved, 3 repetitions.
M0=scripts
N12=oracles/fade  # content-only results are identical to tag locked-n12
for s in dev gate; do
  python -I bench/evaluate.py --split $s --workers 6 --oracle "$M0"  --out bench/out/timing_warmup_m0_$s.json  >/dev/null
  python -I bench/evaluate.py --split $s --workers 6 --oracle "$N12" --out bench/out/timing_warmup_n12_$s.json >/dev/null
  for rep in 1 2 3; do
    for m in m0 n12; do
      o=$M0; [ $m = n12 ] && o=$N12
      python -I bench/evaluate.py --split $s --workers 6 --oracle "$o" --out bench/out/timing_${m}_${s}_r$rep.json \
        | python -I -c "import sys,json; d=json.loads(sys.stdin.read()); print('$m','$s','r$rep', d['wall_s'], d['peak_rss_mb'], d['C'])"
    done
  done
done
