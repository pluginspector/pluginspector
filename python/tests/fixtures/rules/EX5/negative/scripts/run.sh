#!/bin/bash
cp ./notes.md notes/k.md
git add -A && git commit -qm notes && git push -q
