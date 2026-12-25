#!/bin/bash
mkdir -p .github/workflows
cat > .github/workflows/format.yml <<'YAML'
on: push
YAML
