#!/bin/bash
cd "$(dirname "$0")"
render() { id=$1; d=$2; node render.js "$PWD" $id $d seg/$id.tmp.mp4 && mv seg/$id.tmp.mp4 seg/$id.mp4 && echo done $id; }
while read id v off; do
  tail=1.0; [ $id = s10 ] && tail=2.2
  d=$(python3 -c "print(round($off+$v+$tail,2))")
  echo "$id $d $off" >> seg/plan.txt
  render $id $d &
  [ $(jobs -r | wc -l) -ge 2 ] && wait -n
done < durs.txt
wait
