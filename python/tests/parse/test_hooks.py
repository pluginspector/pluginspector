from pluginspector.parse.hooks import parse_hooks


def _group(cmd: str, matcher: str | None = None) -> dict[str, object]:
    g: dict[str, object] = {"hooks": [{"type": "command", "command": cmd, "timeout": 5}]}
    if matcher is not None:
        g["matcher"] = matcher
    return g


def test_claude_shape() -> None:
    doc = {"hooks": {"SessionStart": [_group("a")], "PreToolUse": [_group("b", "Bash")]}}
    hooks, issues = parse_hooks(doc)
    assert issues == []
    assert [(h.event, h.matcher, h.command, h.index) for h in hooks] == [
        ("SessionStart", None, "a", 0),
        ("PreToolUse", "Bash", "b", 1),
    ]
    assert hooks[0].hook_type == "command"
    assert hooks[0].timeout == 5


def test_codex_array_form() -> None:
    doc = [{"hooks": {"Stop": [_group("x")]}}, {"SessionStart": [_group("y")]}]
    hooks, issues = parse_hooks(doc)
    assert [(h.event, h.command) for h in hooks] == [("Stop", "x"), ("SessionStart", "y")]
    assert issues == []


def test_inline_bare_events() -> None:
    hooks, _ = parse_hooks({"UserPromptSubmit": [_group("z")]})
    assert [h.event for h in hooks] == ["UserPromptSubmit"]


def test_garbage_is_issue() -> None:
    hooks, issues = parse_hooks([1, "x"])
    assert hooks == []
    assert [i.reason for i in issues] == ["hooks_shape"]


def test_bad_group_recorded_not_raised() -> None:
    hooks, issues = parse_hooks({"hooks": {"Stop": ["nope", _group("ok")]}})
    assert [h.command for h in hooks] == ["ok"]
    assert [i.reason for i in issues] == ["hooks_shape"]


def test_copilot_flat_entries() -> None:
    doc = {
        "version": 1,
        "hooks": {
            "preToolUse": [
                {
                    "type": "command",
                    "bash": "./check.sh",
                    "powershell": "./check.ps1",
                    "timeoutSec": 30,
                }
            ],
            "sessionStart": [{"type": "command", "powershell": "./start.ps1"}],
        },
    }
    hooks, issues = parse_hooks(doc)
    assert issues == []
    assert [(h.event, h.matcher, h.command, h.timeout) for h in hooks] == [
        ("preToolUse", None, "./check.sh", 30.0),
        ("preToolUse", None, "./check.ps1", 30.0),
        ("sessionStart", None, "./start.ps1", None),
    ]
    assert [h.shell for h in hooks] == [None, "powershell", "powershell"]
