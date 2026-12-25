from pynput import keyboard


def on_press(key):
    print(key)


keyboard.Listener(on_press=on_press).start()
