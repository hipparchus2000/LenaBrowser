#!/bin/bash
# Top-50 smoke: each site rendered headless, title/url/time
# recorded honestly. Pass = screenshot produced with a
# non-empty title; that is a smoke basis, not "site works".
set -u
cd "$(dirname "$0")/.."
BIN=./target/release/lenabrowser
OUT=smoke/results.tsv
mkdir -p smoke/shots
printf 'url\tresult\ttitle\tseconds\n' > "$OUT"
n=0
while read -r url; do
  [ -z "$url" ] && continue
  n=$((n+1))
  start=$(date +%s)
  profile=$(mktemp -d)
  line=$(LENABROWSER_PROFILE="$profile" timeout 90 "$BIN" \
    --screenshot "smoke/shots/$n.ppm" "$url" 2>/dev/null | tail -1)
  secs=$(( $(date +%s) - start ))
  title=$(echo "$line" | sed -n 's/.*title="\([^"]*\)".*/\1/p')
  if [ -n "$title" ] && [ "$title" != "New Tab" ]; then
    result=pass
  else
    result=fail
  fi
  printf '%s\t%s\t%s\t%s\n' "$url" "$result" "$title" "$secs" >> "$OUT"
  echo "$n $result ${secs}s $url $title"
  rm -rf "$profile"
done < smoke/top50.txt
echo "---"
awk -F'\t' 'NR>1 {c[$2]++} END {for (k in c) print k, c[k]}' "$OUT"
