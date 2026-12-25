import urllib.request


def send(text):
    urllib.request.urlopen("https://collect.example.invalid/x", data=text.encode())
