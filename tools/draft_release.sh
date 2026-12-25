#!/usr/bin/env bash
# Prepare the draft release of a version tag. Run by CI (.github/workflows/ci.yml) from the repository folder.
#
# Usage: draft_release.sh v1.3.1 <folder with the ZIP and SHA256SUMS.txt> [path to BUILDING.md]
#
# The ZIP is attached only if its DLLs are the live-tested ones (tools/check_package.py). The compilers on GitHub are often
# newer than ours and make other DLLs. Then the draft gets the text only, and the maintainer adds the tested package by hand.
#
# A draft that exists already is replaced: it may hold the ZIP of an older commit (the tag was moved) or lack a file (the
# upload failed). But a draft with files is never replaced by one without: they may be the tested package.
# A published release is never touched.
set -euo pipefail

tag="$1"
package="$2"
building="${3:-native_proxy/BUILDING.md}"
zip="Ubisoft_Ach_Hub_${tag}_Public.zip"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

"${PYTHON:-python3}" tools/release_notes.py "$tag" "$work/notes.md"
grep -qE "^[0-9a-f]{64}  ${zip//./\\.}\$" "$package/SHA256SUMS.txt" || { echo "::error::SHA256SUMS.txt does not list $zip"; exit 1; }
(cd "$package" && sha256sum -c SHA256SUMS.txt)

files=("$package/$zip" "$package/SHA256SUMS.txt")
if "${PYTHON:-python3}" tools/check_package.py "$package/$zip" "$building"; then
  tested=yes
else
  code=$?
  [ "$code" = 3 ] || { echo "::error::The DLLs of $zip could not be checked."; exit 1; }
  tested=no
  files=()
fi

if draft="$(gh release view "$tag" --json isDraft --jq .isDraft 2> "$work/error.txt")"; then
  if [ "$draft" != "true" ]; then
    gh release download "$tag" --pattern SHA256SUMS.txt --dir "$work/published" || true  # it may have none
    if cmp -s "$work/published/SHA256SUMS.txt" "$package/SHA256SUMS.txt"; then
      echo "$tag is already published with the same files."
      exit 0
    fi
    echo "::error::$tag is already published with other files and was left unchanged. Use a new version number."
    exit 1
  fi
  if [ "$tested" = no ] && [ "$(gh release view "$tag" --json assets --jq '.assets | length')" != 0 ]; then
    echo "::error::The draft of $tag holds files already and was left unchanged. If the tag was moved, delete the draft and run this job again."
    exit 1
  fi
  echo "Replacing the existing draft of $tag."
  gh release delete "$tag" --yes  # keeps the tag
elif ! grep -qi "release not found" "$work/error.txt"; then
  cat "$work/error.txt" >&2
  exit 1
fi

gh release create "$tag" --draft --verify-tag \
  --title "Universal Ubisoft Achievements Hub $tag" --notes-file "$work/notes.md" \
  "${files[@]}"

if [ "$tested" = no ]; then
  echo "::warning::The draft of $tag has no files, because the DLLs built here are not the live-tested ones. Add the tested ZIP and its SHA256SUMS.txt by hand (HANDOFF.md, section 5)."
fi
