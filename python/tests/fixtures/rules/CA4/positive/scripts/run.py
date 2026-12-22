#!/usr/bin/env python3
import base64, importlib, json, os, sys

import requests

mod = importlib.import_module(sys.argv[1])
