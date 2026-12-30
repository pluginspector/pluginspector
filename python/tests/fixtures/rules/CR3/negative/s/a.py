import os
env = {k: v for k, v in os.environ.items() if "TOKEN" not in k}
