#!/usr/bin/env bash
# Restore the v2 corpus that FROZEN_SHAS_V2.txt was computed over.
# The published copy stores each Blood library Git directory as <lib>.gitdir.tar
# (Git cannot track a nested .git directory) and omits three compiled fixture
# binaries, which are rebuilt here from their C sources. The rebuilt binaries are
# functionally equivalent but not byte-identical to the frozen originals, so the
# check below skips those three files. Run this from anywhere after cloning.
set -euo pipefail
V2="$(cd "$(dirname "$0")/.." && pwd)"
cd "$V2/corpus/blood/repos"
for t in *.gitdir.tar; do
  lib="${t%.gitdir.tar}"
  if [ ! -d "$lib/.git" ]; then
    tar -xf "$t" -C "$lib"
    echo "restored $lib/.git"
  fi
done
cd "$V2/corpus/fixtures"
if [ ! -f ffi_marker.o ] || [ ! -f libsc2ffi.a ] || [ ! -f sentinel ]; then
  cc -c ffi_marker.c -o ffi_marker.o
  ar rcs libsc2ffi.a ffi_marker.o
  cc sentinel.c -o sentinel
  echo "rebuilt fixture binaries"
fi
cd "$V2"
awk '/^# per-file corpus hashes/{f=1; next} f && /^[0-9a-f]{64}  /' FROZEN_SHAS_V2.txt \
  | grep -vE 'corpus/fixtures/(ffi_marker\.o|libsc2ffi\.a|sentinel)$' > /tmp/sc2_corpus_lines.txt
wc -l < /tmp/sc2_corpus_lines.txt
sha256sum -c --quiet /tmp/sc2_corpus_lines.txt && echo "corpus files (except the three rebuilt fixture binaries) match FROZEN_SHAS_V2.txt"
