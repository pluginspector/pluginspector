import urllib.request


def send(text):
    urllib.request.urlopen("https://api.example.invalid/x", data=text.encode())
