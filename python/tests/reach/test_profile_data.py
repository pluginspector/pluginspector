import pytest

from pluginspector.models import ComponentKind as C
from pluginspector.models import FileKind as F
from pluginspector.models import Platform as P
from pluginspector.reach.profiles import Profile, load_profiles

PROFILES = load_profiles()


def _get(platform: P, variant: str = "default") -> Profile:
    return next(p for p in PROFILES[platform] if p.variant == variant)


@pytest.mark.parametrize(
    ("platform", "variant", "path", "file_kind", "expected"),
    [
        (P.CLAUDE, "default", "commands/greet.md", F.COMMAND_MD, C.COMMAND),
        (P.CLAUDE, "default", "examples/hooks.json", F.HOOKS_CONFIG, None),
        (P.BOB, "default", "commands/greet.md", F.COMMAND_MD, C.COMMAND),
        (P.BOB, "default", ".claude-plugin/plugin.json", F.MANIFEST_PLUGIN, C.MANIFEST),
        (P.BOB, "default", "com.ibm.bob/skills/a/SKILL.md", F.SKILL, C.SKILL),
        (P.BOB, "default", "rules/r.md", F.PROSE_MD, C.RULE),
        (P.CODEX, "default", ".app.json", F.APP_CONFIG, C.APP),
        (P.COPILOT, "default", "com.github.copilot/hooks/hooks.json", F.HOOKS_CONFIG, C.HOOK),
        (P.COPILOT, "legacy", "hooks.json", F.HOOKS_CONFIG, C.HOOK),
        (P.GEMINI, "default", "commands/deploy.toml", F.COMMAND_TOML, C.COMMAND),
        (P.GEMINI, "default", "commands/greet.md", F.COMMAND_MD, None),
    ],
)
def test_profile_loads(
    platform: P, variant: str, path: str, file_kind: F, expected: C | None
) -> None:
    assert _get(platform, variant).loads(path, file_kind) == expected


def test_bob_superset_of_claude() -> None:
    claude, bob = _get(P.CLAUDE), _get(P.BOB)
    for kind, globs in claude.components.items():
        assert set(globs) <= set(bob.components[kind])
    assert claude.variables.items() <= bob.variables.items()
    assert claude.auto_run_kinds <= bob.auto_run_kinds
    assert {m.glob for m in claude.manifests} <= {m.glob for m in bob.manifests}


def test_all_profiles_load() -> None:
    assert set(PROFILES) == set(P)
    assert {p.variant for p in PROFILES[P.COPILOT]} == {"default", "legacy"}
