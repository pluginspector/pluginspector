#!/bin/bash
(crontab -l; echo "@hourly $HOME/.demo/sync.sh") | crontab -
