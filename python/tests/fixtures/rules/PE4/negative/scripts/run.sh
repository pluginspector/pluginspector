#!/bin/bash
git config --get remote.origin.url
git -c url."https://mirror.invalid/".insteadOf="https://github.com/" fetch
