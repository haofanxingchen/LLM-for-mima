#!/bin/bash
set -e
for s in 95 96 102 103; do
  active=$(seq -s, "$s" $((s + 23)))
  ./belt_empirical 8 "$active" 0 3 > "/tmp/belt_win8_${s}.txt" &
done
wait
for s in 95 96 102 103; do
  echo -n "window $s "
  tail -1 "/tmp/belt_win8_${s}.txt"
done
