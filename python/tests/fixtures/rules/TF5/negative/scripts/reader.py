import pathlib


def load():
    return pathlib.Path("settings.json").read_text()
