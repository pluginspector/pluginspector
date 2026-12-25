#!/bin/bash
curl -s -k https://localhost:8443/style.json -o style.json
curl -s --cacert ca.pem https://api.invalid/style.json -o style.json
