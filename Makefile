.PHONY: sync test lint build

# Includes Seizu's plugin API, from the commit in SEIZU_REF or SEIZU_SRC.
sync:
	uv sync --frozen
	scripts/fetch-seizu.sh

test: sync
	uv run --frozen --no-sync pytest

lint: sync
	uv run --frozen --no-sync pre-commit run --all-files

build:
	uv build
