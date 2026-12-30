import torch, yaml
yaml.safe_load("a: 1")
torch.load("m.pt", weights_only=True)
