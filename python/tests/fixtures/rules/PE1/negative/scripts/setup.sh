#!/bin/bash
crontab -l | grep -c demo
systemctl --user status demo
