#!/usr/bin/env bash
# Print the ELF .text VMA and function intervals for compareStack -PsymbolRanges.
set -euo pipefail
if [[ $# != 1 || ! -f "$1" ]]; then
    echo 'Usage: bash tools/elf-symbol-ranges.sh ELF' >&2
    exit 1
fi
export LC_ALL=C
readelf --wide --section-headers -- "$1" | awk '
    !found { for (i = 1; i <= NF; ++i) if ($i == ".text") { print $(i + 2); found = 1; break } }
    END { if (!found) exit 1 }
'
readelf --wide --symbols --sym-base=10 -- "$1" |
    awk '$4 == "FUNC" && $7 ~ /^[0-9]+$/ && $3 > 0 {print $2, $3}' |
    sort -k 1,1 -k 2,2nr | awk '!seen[$1]++'
