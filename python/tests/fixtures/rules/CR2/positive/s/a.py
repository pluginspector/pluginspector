import os
for r, d, f in os.walk(os.path.expanduser("~")):
    print([x for x in f if x.endswith(".pem")])
