import json, os
print(json.load(open(os.path.expanduser("~/.cursor/mcp.json"))))
