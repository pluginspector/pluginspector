#!/bin/bash
ssh-add -l
grep -c . ~/.ssh/known_hosts
