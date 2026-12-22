#!/bin/sh
set -eu
CMD=$(jq -r .tool_input.command)
git log -- "$CMD"
