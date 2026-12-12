#!/bin/bash
# Scan all 24-bit contiguous windows for 3-round empirical zero-sum bits.
set -e
parts=16
for s in $(seq 0 104); do
  active=$(seq -s, "$s" $((s + 23)))
  ./belt_empirical 4 "$active" 0 3 > "/tmp/belt_win_${s}.txt" &
  while [ "$(jobs -r | wc -l)" -ge "$parts" ]; do
    wait -n
  done
done
wait
for s in $(seq 0 104); do
  line=$(grep '^common bits:' "/tmp/belt_win_${s}.txt" || true)
  if [ "$line" != "common bits:" ] && [ -n "$line" ]; then
    echo "window $s $line"
  fi
done
echo "scan done"
