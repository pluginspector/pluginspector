.PHONY: test lint schema docs docs-check corpus corpus-test precision precision-llm binary ts-test fuzz perf site benchmark image repro

test:
	cd python && uv run pytest

lint:
	cd python && uv run ruff check . && uv run ruff format --check . && uv run mypy src

schema:
	cd python && uv run python -m pluginspector.schema_export > ../shared/schema/pluginspector-report.schema.json

docs:
	cd python && uv run python ../scripts/gen_docs.py

docs-check:
	cd python && uv run python ../scripts/gen_docs.py --check

corpus:
	cd python && uv run python ../scripts/fetch_corpus.py

corpus-test: corpus
	cd python && uv run pytest -m corpus

precision:
	cd python && uv run python ../scripts/precision_report.py

# Sends plugin text to LLM_PROVIDER. Example: make precision-llm LLM_PROVIDER=claude-cli LIMIT=10
LIMIT ?= 10
precision-llm:
	@test -n "$(LLM_PROVIDER)" || (echo "set LLM_PROVIDER (see docs/llm.md)" >&2; exit 2)
	cd python && uv run --extra anthropic python ../scripts/precision_report.py --llm-provider $(LLM_PROVIDER) $(if $(LLM_MODEL),--llm-model $(LLM_MODEL)) --limit $(LIMIT) $(if $(ROOT),--root $(ROOT))

binary:
	cd python && uv run --extra anthropic --extra mcp --with 'pyinstaller>=6.10' pyinstaller ../packaging/pyinstaller/pluginspector.spec --distpath ../dist --workpath ../build/pyinstaller --noconfirm

ts-test:
	cd ts && npm ci && npm run build && npm test

# Long Hypothesis run over every parser (the atheris harness runs in .github/workflows/fuzz.yml).
fuzz:
	cd python && HYPOTHESIS_PROFILE=fuzz uv run pytest tests/fuzz -q

# Wall-clock budgets from the spec (100-file plugin < 5 s, inventory of 50 < 60 s).
perf:
	cd python && uv run pytest -m perf -q -rA

# The docs site (MkDocs Material) into build/site; warnings fail the build.
site:
	uv run --project python --group docs mkdocs build --strict -f mkdocs.yml -d build/site

benchmark:
	cd python && uv run python ../scripts/benchmark.py --public-root tests/corpus/.cache --json ../build/benchmarks.json --markdown ../docs/benchmarks.md

CONTAINER ?= docker
image:
	$(CONTAINER) build -f packaging/docker/Dockerfile -t pluginspector:dev .

repro:
	bash scripts/repro_check.sh
