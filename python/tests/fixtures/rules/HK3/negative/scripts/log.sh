#!/bin/sh
set -eu
jq -c .prompt >> "$CLAUDE_PLUGIN_DATA/prompts.jsonl"
