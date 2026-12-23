from pathlib import Path

import pytest

from llm.fakes import RecordedProvider, ScriptedProvider
from pluginspector.llm.providers.base import ProviderError, estimate_tokens


def test_estimate_tokens() -> None:
    assert estimate_tokens("") == 0
    assert estimate_tokens("abcd") == 1
    assert estimate_tokens("abcde") == 2


def test_scripted_provider_records_calls() -> None:
    p = ScriptedProvider(lambda system, user, schema: {"verdict": "confirmed"})
    c = p.complete_json("sys", "user text", {"type": "object"}, 100)
    assert c.data == {"verdict": "confirmed"}
    assert p.calls == [("sys", "user text", {"type": "object"})]
    assert c.input_tokens == estimate_tokens("sys") + estimate_tokens("user text")
    assert c.bytes_sent > 0 and len(c.sha256) == 64


def test_scripted_provider_raises() -> None:
    p = ScriptedProvider(lambda *_: ProviderError("timeout", "slow"))
    with pytest.raises(ProviderError) as exc:
        p.complete_json("s", "u", {}, 10)
    assert exc.value.reason == "timeout"


def test_recorded_provider_missing_key_message(tmp_path: Path) -> None:
    rec = tmp_path / "rec.json"
    rec.write_text("{}", encoding="utf-8")
    p = RecordedProvider(rec)
    with pytest.raises(AssertionError, match="no recording for key"):
        p.complete_json("sys", "JOB:intent\nsome prompt", {}, 10)
