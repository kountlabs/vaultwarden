#!/usr/bin/env bash
# build/copy-assets.sh — lay the Kount look's files over a built web vault (plan bulk-access-and-polish D13).
#
#   bash apps/vaultwarden-kount/build/copy-assets.sh <assets dir> <web-vault dir>
#
# build.sh calls it directly after it lays the web vault into the image's tree. Every file under <assets dir> but its
# README.md replaces the web vault's file of the same path. Everything is checked before anything is copied, so one bad
# path leaves every destination unchanged:
#   - the two roots are real directories, not links (the trusted roots; their own ancestors are the caller's host paths);
#   - every entry under <assets dir> is a regular file or a directory — a link or anything else is refused
#     (BUILD_FAIL reason=asset-source-unsafe), never skipped;
#   - every directory between the web vault's root and a target is a real directory, not a link, and the target itself
#     is a regular file, not a link (reason=asset-target-unsafe) — the web vault is the output of a build that ran fetched
#     code, so a planted link must never steer a write outside it;
#   - a target with no file of its path in the web vault fails (reason=asset-target-missing), so a mistyped path, or one
#     upstream renamed, never copies silently and never adds a file upstream does not serve.
set -euo pipefail
export LC_ALL=C

assets="${1:?copy-assets.sh needs the assets directory}"
vault="${2:?copy-assets.sh needs the web-vault directory}"
fail() { echo "BUILD_FAIL reason=$1" >&2; exit 1; }
real_dir() { [ -d "$1" ] && [ ! -L "$1" ]; }

real_dir "$vault" || fail "web-vault-missing dir=$vault (a real directory, not a link)"
real_dir "$assets" || fail "assets-missing dir=$assets (a real directory, not a link)"

# Anything under the assets that is neither a regular file nor a directory — a link above all — is refused.
odd="$(find "$assets" -mindepth 1 ! -type f ! -type d -print -quit)"
[ -z "$odd" ] || fail "asset-source-unsafe path=${odd#"$assets/"} (only regular files are laid over the web vault)"

files=()
while IFS= read -r -d '' file; do
  rel="${file#"$assets/"}"
  [ "$rel" = README.md ] && continue
  files+=("$rel")
done < <(find "$assets" -type f -print0 | sort -z)
[ "${#files[@]}" -gt 0 ] || fail "assets-empty dir=$assets"

problems=0
for rel in "${files[@]}"; do
  case "/$rel/" in
    */../* | */./* | *//*) echo "BUILD_FAIL reason=asset-source-unsafe path=$rel (not a plain relative path)" >&2; problems=1; continue ;;
  esac
  # Every directory between the root and the target, the deepest last.
  dir="$vault"
  unsafe=""
  IFS=/ read -r -a parts <<< "$rel"
  for part in "${parts[@]:0:${#parts[@]}-1}"; do
    dir="$dir/$part"
    if [ -L "$dir" ] || { [ -e "$dir" ] && [ ! -d "$dir" ]; }; then unsafe="$dir"; break; fi
  done
  target="$vault/$rel"
  if [ -n "$unsafe" ]; then
    echo "BUILD_FAIL reason=asset-target-unsafe path=$rel (${unsafe#"$vault/"} is a link or not a directory)" >&2
    problems=1
  elif [ -L "$target" ] || { [ -e "$target" ] && [ ! -f "$target" ]; }; then
    echo "BUILD_FAIL reason=asset-target-unsafe path=$rel (the web vault's file is a link or not a regular file)" >&2
    problems=1
  elif [ ! -e "$target" ]; then
    echo "BUILD_FAIL reason=asset-target-missing path=$rel (no file of that path in the built web vault)" >&2
    problems=1
  fi
done
[ "$problems" -eq 0 ] || exit 1

for rel in "${files[@]}"; do
  cp -- "$assets/$rel" "$vault/$rel"
done
echo "ASSETS_OK copied=${#files[@]}"
