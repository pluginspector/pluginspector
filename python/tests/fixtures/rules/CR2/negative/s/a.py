import os
for r, d, f in os.walk("docs"):
    print([x for x in f if x.endswith(".md")])
