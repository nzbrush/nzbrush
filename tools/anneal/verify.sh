#!/bin/sh
# Stage only the production decision and its proof, outside the Cargo workspace.
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
src="$here/../../crates/nzbrush-engine/src/engine/download/tail_hedges/selection.rs"
stage=$(mktemp -d "${TMPDIR:-/tmp}/nzbrush-anneal.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM
cp "$src" "$here/request.json" "$here/Spec.lean" "$here/Proof.lean" "$stage/"
cargo-anneal verify --request "$stage/request.json" "$@"
