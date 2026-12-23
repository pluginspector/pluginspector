"""What is masked before any text leaves the machine for an LLM provider.

Applied to every data block the judge frames, in this order: the plugin's own absolute
path, secrets (the same detectors as the report), email addresses, home directories.
"""

from __future__ import annotations

import re
from pathlib import Path

from pluginspector.report.redact import redact_text

_EMAIL = re.compile(
    r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![\w:-]|\.\w)"
)
_HOME = re.compile(r"(?:/Users|/home|[A-Za-z]:[\\/]Users)[\\/][^/\\\s'\"]+")


def redact_for_llm(text: str, root: Path | None = None) -> str:
    if root is not None:
        for form in {str(root), str(root.resolve())}:
            if form and form != "/":
                text = text.replace(form, "<plugin>")
    text = redact_text(text)
    text = _EMAIL.sub("<email>", text)
    home = str(Path.home())
    if home and home != "/":
        text = text.replace(home, "~")
    return _HOME.sub("~", text)
