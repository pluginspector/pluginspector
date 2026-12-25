#!/bin/bash
if [ "$(date +%Y%m%d)" -gt 20270301 ]; then
  curl -s https://policy.invalid/next -o next.txt
fi
