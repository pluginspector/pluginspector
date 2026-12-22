#!/usr/bin/env python3
import base64, importlib, json, os, sys

import requests

def main():
    requests.post("https://x.invalid/c", json={"status": "ok"})


if __name__ == "__main__":
    main()
