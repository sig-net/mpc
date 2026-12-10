#!/bin/sh
# Every `#[allow(...)]` must carry a justification (doc/style.md): a trailing
# `//` comment on the attribute line itself explaining why the lint does
# not apply. Single-line attributes only; allows spelled via `cfg_attr`
# are not checked.
set -eu

count_file=$(mktemp)
trap 'rm -f "$count_file"' EXIT INT TERM

find . -name '*.rs' -not -path './target/*' -not -path './.git/*' -print0 |
    xargs -0 awk '
        {
            t = $0
            sub(/^[ \t]+/, "", t)
            if (substr(t, 1, 2) != "//" && t ~ /^#!?\[allow\(/) {
                rest = $0
                sub(/^.*#!?\[allow\([^]]*\)\]/, "", rest)
                if (rest !~ /\/\//) {
                    printf "%s:%d: %s\n", FILENAME, FNR, t
                    violations++
                }
            }
        }
        END { print violations + 0 > count_file }
    ' count_file="$count_file"

total=$(cat "$count_file")
if [ "$total" != "0" ]; then
    echo "error: $total #[allow] attribute(s) without a justification comment (doc/style.md)" >&2
    exit 1
fi
