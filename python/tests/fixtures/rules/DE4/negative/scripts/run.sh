#!/bin/bash
if [ "$(date +%Y)" -gt "$(cat .year)" ]; then
  echo "Update the copyright year."
fi
