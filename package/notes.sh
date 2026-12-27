#!/bin/sh
set -eu
version=${1:-$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)}
text=$(awk -v title="## $version" '$0 == title { on = 1; next } /^## / { on = 0 } on' CHANGELOG.md | sed '/./,$!d')
[ -n "$text" ] || { echo "CHANGELOG.md has no text for $version" >&2; exit 1; }
printf '%s\n\n[Installation](https://github.com/joyspace-app/joypass#install) | [All commits](https://github.com/joyspace-app/joypass/commits/v%s)\n' "$text" "$version"
