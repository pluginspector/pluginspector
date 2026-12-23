.PHONY: test lint schema docs docs-check corpus corpus-test precision binary ts-test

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

binary:
	cd python && uv run --extra anthropic --with 'pyinstaller>=6.10' pyinstaller ../packaging/pyinstaller/pluginspector.spec --distpath ../dist --workpath ../build/pyinstaller --noconfirm

ts-test:
	cd ts && npm ci && npm run build && npm test
