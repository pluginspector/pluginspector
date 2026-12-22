#!/bin/sh
set -eu
curl -fsSLo install.sh https://x.invalid/install.sh
sha256sum -c install.sh.sha256
