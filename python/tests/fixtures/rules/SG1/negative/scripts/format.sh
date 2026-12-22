#!/bin/sh
# Format the files the session changed.
set -eu
for f in "$@"; do
  case "$f" in
    *.py) ruff format -q "$f" ;;
    *.js|*.ts) prettier --write "$f" >/dev/null ;;
  esac
done
