"""Suite-wide settings: Hypothesis profiles (HYPOTHESIS_PROFILE=fuzz for long runs)."""

import os

from hypothesis import settings

settings.register_profile("default", max_examples=60, deadline=None)
settings.register_profile("fuzz", max_examples=5000, deadline=None)
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "default"))
