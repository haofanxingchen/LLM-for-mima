#!/bin/bash
# Usage: belt_split.sh <seed> <parts> <active-list>
set -e
seed=${1:-0}
parts=${2:-16}
active=${3:-"75,76,77,78,79,80,81,82,83,84,85,86,87,88,89,90,96,97,98,99,100,101,102,103,104,105,106,107,108,109,110,111"}
total=$((1 << 32))
step=$((total / parts))
rm -f /tmp/belt_split_part_*.txt
for ((i=0; i<parts; i++)); do
  s=$((i * step))
  if ((i == parts - 1)); then e=$total; else e=$(((i + 1) * step)); fi
  ./belt_empirical 1 "$active" "$seed" 3 "$s" "$e" > "/tmp/belt_split_part_$i.txt" &
done
wait
cat /tmp/belt_split_part_*.txt
