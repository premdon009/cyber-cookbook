#!/usr/bin/env bash
# Usage: attack_check.sh T1558.003 T1003.001 ...   (or pipe IDs on stdin)
# Prints: ID  OK|REDIRECT->newID  title
ids=("$@"); [ ${#ids[@]} -eq 0 ] && mapfile -t ids
for id in "${ids[@]}"; do
  path=${id/./\/}
  html=$(curl -s -m 20 "https://attack.mitre.org/techniques/$path/")
  red=$(grep -io 'http-equiv="refresh"[^>]*' <<<"$html" | grep -o 'T[0-9]\{4\}\(/[0-9]\{3\}\)\?' | head -1)
  if [ -n "$red" ]; then
    new=${red/\//.}; html=$(curl -s -m 20 "https://attack.mitre.org/techniques/$red/")
    t=$(grep -o '<title>[^<]*' <<<"$html" | sed 's/<title>//'); echo "$id REDIRECT->$new  $t"
  elif [ -z "$html" ]; then echo "$id EMPTY"
  else t=$(grep -o '<title>[^<]*' <<<"$html" | sed 's/<title>//'); echo "$id OK  $t"; fi
done
