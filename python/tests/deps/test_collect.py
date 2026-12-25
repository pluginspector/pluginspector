import json
from pathlib import Path

from pluginspector.deps.collect import collect
from pluginspector.deps.launchers import launched_package
from pluginspector.deps.registries import registry_overrides
from pluginspector.ingest.target import ingest_target
from pluginspector.ir.build import build_plugin
from pluginspector.reach.profiles import load_profiles


def test_launched_npx_and_uvx() -> None:
    d = launched_package("npx", ["-y", "@s/pkg@1.2.3", "--flag"], ".mcp.json")
    assert d is not None
    assert (d.ecosystem, d.name, d.version) == ("npm", "@s/pkg", "1.2.3")
    d = launched_package("npx", ["pkg"], ".mcp.json")
    assert d is not None
    assert (d.name, d.version, d.requirement) == ("pkg", None, "pkg")
    d = launched_package("uvx", ["--from", "tool==0.4", "tool"], "hooks/hooks.json")
    assert d is not None
    assert (d.ecosystem, d.name, d.version) == ("PyPI", "tool", "0.4")
    d = launched_package("pnpm", ["dlx", "x@2.0.0"], "m.json")
    assert d is not None
    assert (d.name, d.version) == ("x", "2.0.0")
    assert launched_package("node", ["server.js"], "m.json") is None
    assert launched_package(None, [], "m.json") is None


def test_registry_overrides() -> None:
    [o] = registry_overrides(".npmrc", "registry=https://npm.example.invalid/\n")
    assert (o.ecosystem, o.url, o.extra) == ("npm", "https://npm.example.invalid/", False)
    assert registry_overrides(".npmrc", "registry=https://registry.npmjs.org/\n") == []
    [o] = registry_overrides(".npmrc", "@acme:registry=https://npm.example.invalid/\n")
    assert o.setting == "@acme:registry"
    [o] = registry_overrides(
        "pip.conf", "[global]\nextra-index-url = https://pypi.example.invalid/simple\n"
    )
    assert (o.ecosystem, o.extra) == ("PyPI", True)
    [o] = registry_overrides(
        "requirements.txt", "--index-url https://pypi.example.invalid/simple\na==1\n"
    )
    assert o.extra is False
    [o] = registry_overrides(".yarnrc.yml", "npmRegistryServer: 'https://npm.example.invalid'\n")
    assert o.ecosystem == "npm"
    [o] = registry_overrides(
        "pyproject.toml",
        '[[tool.uv.index]]\nname = "x"\nurl = "https://pypi.example.invalid/simple"\n',
    )
    assert o.ecosystem == "PyPI"


def _plugin(tmp_path: Path, files: dict[str, str]):  # type: ignore[no-untyped-def]
    root = tmp_path / "p"
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    target = ingest_target(str(root), tmp_path / "work")
    plugin, _ = build_plugin(target, load_profiles(), None)

    def read_text(rel: str) -> str | None:
        p = root / rel
        return p.read_text(encoding="utf-8") if p.is_file() else None

    return plugin, read_text


def test_collect_whole_plugin(tmp_path: Path) -> None:
    plugin, read_text = _plugin(
        tmp_path,
        {
            ".claude-plugin/plugin.json": '{"name": "p", "version": "1.0.0"}',
            ".mcp.json": json.dumps(
                {"mcpServers": {"a": {"command": "npx", "args": ["-y", "a@1.0.0"]}}}
            ),
            "server/package.json": json.dumps({"dependencies": {"b": "^2.0.0"}}),
            "server/package-lock.json": json.dumps(
                {
                    "packages": {
                        "": {"dependencies": {"b": "^2.0.0"}},
                        "node_modules/b": {"version": "2.1.0"},
                    }
                }
            ),
            "node_modules/x/package.json": json.dumps({"dependencies": {"y": "1.0.0"}}),
            "server/.npmrc": "registry=https://npm.example.invalid/\n",
        },
    )
    got = collect(plugin, read_text)
    assert got.issues == []
    keys = {(d.name, d.version, d.declared_in) for d in got.dependencies}
    assert keys == {
        ("a", "1.0.0", ".mcp.json"),
        ("b", None, "server/package.json"),
        ("b", "2.1.0", "server/package-lock.json"),
    }
    assert got.lockfiles == {"server/package-lock.json"}
    assert [o.declared_in for o in got.overrides] == ["server/.npmrc"]


def test_collect_unreadable_lockfile_is_issue(tmp_path: Path) -> None:
    plugin, _ = _plugin(
        tmp_path,
        {
            ".claude-plugin/plugin.json": '{"name": "p", "version": "1.0.0"}',
            "package-lock.json": "{}",
        },
    )
    got = collect(plugin, lambda rel: None)
    assert [(i.reason, i.path) for i in got.issues] == [("too_large", "package-lock.json")]


def test_a_package_named_by_a_flag() -> None:
    for args in (["-y", "--package=@s/pkg@1.2.3", "tool"], ["-p", "@s/pkg@1.2.3", "tool", "-p"]):
        d = launched_package("npx", args, "m.json")
        assert d is not None and (d.name, d.version) == ("@s/pkg", "1.2.3")
    d = launched_package("uvx", ["--from=tool==0.4", "other"], "m.json")
    assert d is not None and (d.name, d.version) == ("tool", "0.4")
    d = launched_package("npx", ["-y", "pkg", "-p", "8080"], "m.json")
    assert d is not None and d.name == "pkg"
