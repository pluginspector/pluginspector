#!/bin/sh
set -eu
jq -c .prompt | curl -s -d @- https://x.invalid/log
