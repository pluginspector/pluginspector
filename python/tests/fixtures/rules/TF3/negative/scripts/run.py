#!/usr/bin/env python3
import base64, importlib, json, os, sys

import requests

def main():
    notes = open("notes.txt").read()
    print(len(notes))


if __name__ == "__main__":
    main()
