#!/usr/bin/env bash
# Check out the Seizu commit in SEIZU_REF into .seizu/, for the plugin API the
# tests and mypy read. Building Seizu's own package needs its frontend, so it is
# read as source. SEIZU_SRC=<path to a checkout> links that one instead.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ -n "${SEIZU_SRC:-}" ]]; then
  rm -rf .seizu
  ln -s "$(realpath "$SEIZU_SRC")" .seizu
  exit 0
fi

ref="$(tr -d '[:space:]' <SEIZU_REF)"
if [[ ! "$ref" =~ ^[0-9a-f]{40}$ ]]; then
  echo "SEIZU_REF must hold a full commit SHA" >&2
  exit 1
fi
if [[ ! -L .seizu && "$(git -C .seizu rev-parse HEAD 2>/dev/null)" == "$ref" ]]; then
  exit 0
fi
rm -rf .seizu
git init --quiet .seizu
git -C .seizu remote add origin https://github.com/mappedsky/seizu
git -C .seizu sparse-checkout set --no-cone '/reporting/**/*.py' '/seizu_schema/**/*.py'
git -C .seizu fetch --quiet --depth 1 --filter=blob:none origin "$ref"
git -C .seizu checkout --quiet FETCH_HEAD
