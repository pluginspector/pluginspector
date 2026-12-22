import pytest

from pluginspector.classify.sniff import classify
from pluginspector.models import FileKind
from pluginspector.parse.manifest import parse_manifest
from pluginspector.parse.markdown import parse_frontmatter
from pluginspector.parse.modes import parse_modes
from pluginspector.parse.safe_yaml import load_yaml
from pluginspector.parse.toml_cmd import parse_toml_command

BOMB = "\n".join(
    ["a: &a [x, x, x, x, x, x, x, x, x]"]
    + [
        f"{chr(98 + i)}: &{chr(98 + i)} [" + ", ".join([f"*{chr(97 + i)}"] * 9) + "]"
        for i in range(12)
    ]
)


def test_yaml_alias_bomb_refused() -> None:
    with pytest.raises(ValueError, match="yaml_too_complex"):
        load_yaml(BOMB)


def test_unsafe_yaml_tag_refused() -> None:
    with pytest.raises(ValueError, match="yaml_unsafe_tag"):
        load_yaml('!!python/object/apply:os.system ["id"]')


def test_safe_yaml_plain() -> None:
    assert load_yaml("a: [1, 2]\n") == {"a": [1, 2]}


def test_classify_survives_alias_bomb() -> None:
    assert classify("m.yaml", BOMB.encode()).kind == FileKind.DATA


def test_frontmatter_body_line() -> None:
    fm, body, line = parse_frontmatter("---\nname: a\n---\nbody")
    assert (fm, body, line) == ({"name": "a"}, "body", 4)


def test_no_frontmatter() -> None:
    assert parse_frontmatter("hello") == ({}, "hello", 1)


def test_invalid_frontmatter_falls_back() -> None:
    text = "---\nname: [unclosed\n---\nbody"
    assert parse_frontmatter(text) == ({}, text, 1)


def test_toml_prompt() -> None:
    assert parse_toml_command('description = "D"\nprompt = "P"\n') == {
        "prompt": "P",
        "description": "D",
    }


def test_modes_from_content_string() -> None:
    doc = {"id": "m", "content": "slug: rev\nname: Reviewer\nroleDefinition: You review.\n"}
    [m] = parse_modes(doc)
    assert (m.slug, m.name, m.role_definition) == ("rev", "Reviewer", "You review.")


def test_custom_modes_list() -> None:
    doc = {
        "customModes": [
            {"slug": "a", "roleDefinition": "A", "groups": ["read"], "whenToUse": "w"},
            {"slug": "b", "roleDefinition": "B", "customInstructions": "c"},
        ]
    }
    modes = parse_modes(doc)
    assert [(m.slug, m.groups, m.when_to_use, m.custom_instructions) for m in modes] == [
        ("a", ["read"], "w", None),
        ("b", [], None, "c"),
    ]


def test_manifest_parse_error_recorded() -> None:
    m = parse_manifest("plugin.json", FileKind.MANIFEST_PLUGIN, b"{broken")
    assert m.raw == {}
    assert m.parse_error


def test_manifest_fields() -> None:
    m = parse_manifest("plugin.json", FileKind.MANIFEST_PLUGIN, b'{"name":"a","version":"1.0"}')
    assert (m.name, m.version, m.parse_error) == ("a", "1.0", None)
