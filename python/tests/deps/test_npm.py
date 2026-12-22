import json

from pluginspector.deps.npm import (
    LIFECYCLE_SCRIPTS,
    install_scripts,
    read_package_json,
    read_package_lock,
    read_pnpm_lock,
    read_yarn_lock,
)


def _by_name(deps):  # type: ignore[no-untyped-def]
    return {d.name: d for d in deps}


def test_package_json_direct_deps() -> None:
    text = json.dumps(
        {"dependencies": {"a": "^1.2.0", "b": "1.0.0"}, "devDependencies": {"c": "~2"}}
    )
    deps, issues = read_package_json("server/package.json", text)
    assert issues == []
    d = _by_name(deps)
    assert set(d) == {"a", "b", "c"}
    assert d["b"].version == "1.0.0"
    assert d["a"].version is None
    assert d["a"].requirement == "^1.2.0"
    assert d["c"].dev is True
    assert all(x.direct and x.ecosystem == "npm" for x in deps)
    assert d["a"].declared_in == "server/package.json"


def test_package_json_sources() -> None:
    text = json.dumps(
        {
            "dependencies": {
                "g": "git+https://example.invalid/x.git#v1",
                "u": "https://example.invalid/x.tgz",
                "p": "file:../p",
                "al": "npm:real-name@1.2.3",
                "gh": "owner/repo",
            }
        }
    )
    deps, _ = read_package_json("package.json", text)
    d = _by_name(deps)
    assert d["g"].source == "git"
    assert d["g"].location == "git+https://example.invalid/x.git#v1"
    assert d["u"].source == "url"
    assert d["p"].source == "path"
    assert d["gh"].source == "git"
    assert d["real-name"].version == "1.2.3"
    assert d["real-name"].source == "registry"


def test_install_scripts() -> None:
    text = json.dumps({"scripts": {"postinstall": "node x.js", "test": "jest"}})
    assert install_scripts(text) == {"postinstall": "node x.js"}
    assert (
        frozenset(
            {
                "preinstall",
                "install",
                "postinstall",
                "prepare",
                "prepublish",
                "preprepare",
                "postprepare",
            }
        )
        == LIFECYCLE_SCRIPTS
    )


def test_package_lock_v3() -> None:
    text = json.dumps(
        {
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"a": "^1.0.0"}},
                "node_modules/a": {
                    "version": "1.2.3",
                    "integrity": "sha512-x",
                    "hasInstallScript": True,
                },
                "node_modules/a/node_modules/b": {"version": "2.0.0", "dev": True},
                "node_modules/@s/c": {
                    "version": "3.0.0",
                    "resolved": "git+ssh://example.invalid/c.git",
                },
            },
        }
    )
    deps, issues = read_package_lock("package-lock.json", text)
    assert issues == []
    d = _by_name(deps)
    assert set(d) == {"a", "b", "@s/c"}
    assert d["a"].version == "1.2.3"
    assert d["a"].install_script is True
    assert d["a"].integrity == "sha512-x"
    assert d["a"].direct is True
    assert d["b"].dev is True
    assert d["b"].direct is False
    assert d["@s/c"].source == "git"


def test_package_lock_v1() -> None:
    text = json.dumps(
        {
            "lockfileVersion": 1,
            "dependencies": {
                "a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}}
            },
        }
    )
    deps, _ = read_package_lock("package-lock.json", text)
    assert {(x.name, x.version) for x in deps} == {("a", "1.0.0"), ("b", "2.0.0")}


def test_pnpm_lock_v9_and_v6() -> None:
    v9 = (
        "lockfileVersion: '9.0'\npackages:\n"
        "  a@1.2.3:\n    resolution: {integrity: sha512-x}\n"
        "  '@s/b@2.0.0(peer@1.0.0)':\n    resolution: {integrity: sha512-y}\n"
    )
    deps, issues = read_pnpm_lock("pnpm-lock.yaml", v9)
    assert issues == []
    assert {(x.name, x.version) for x in deps} == {("a", "1.2.3"), ("@s/b", "2.0.0")}
    v6 = (
        "lockfileVersion: '6.0'\npackages:\n"
        "  /a/1.2.3:\n    resolution: {integrity: sha512-x}\n"
        "  /@s/b/2.0.0:\n    dev: true\n"
    )
    deps, _ = read_pnpm_lock("pnpm-lock.yaml", v6)
    assert {(x.name, x.version) for x in deps} == {("a", "1.2.3"), ("@s/b", "2.0.0")}


def test_yarn_lock_classic_and_berry() -> None:
    classic = (
        "# yarn lockfile v1\n\n"
        '"a@^1.0.0", a@^1.1.0:\n  version "1.2.3"\n  resolved "https://registry.yarnpkg.com/a/-/a-1.2.3.tgz"\n\n'
        '"@s/b@^2":\n  version "2.0.1"\n'
    )
    deps, issues = read_yarn_lock("yarn.lock", classic)
    assert issues == []
    assert {(x.name, x.version) for x in deps} == {("a", "1.2.3"), ("@s/b", "2.0.1")}
    berry = (
        "__metadata:\n  version: 6\n\n"
        '"a@npm:^1.0.0":\n  version: 1.2.3\n  resolution: "a@npm:1.2.3"\n'
    )
    deps, _ = read_yarn_lock("yarn.lock", berry)
    assert [(x.name, x.version) for x in deps] == [("a", "1.2.3")]


def test_malformed_lockfiles_are_issues() -> None:
    bomb = "a: &a [x]\n" + "".join(f"b{i}: *a\n" for i in range(200))
    cases = [
        (read_package_lock, "package-lock.json", "{not json"),
        (read_package_lock, "package-lock.json", "[1, 2]"),
        (read_package_json, "package.json", '"string"'),
        (read_pnpm_lock, "pnpm-lock.yaml", bomb),
        (read_yarn_lock, "yarn.lock", "__metadata:\n  version: [\n"),
    ]
    for reader, path, text in cases:
        deps, issues = reader(path, text)
        assert deps == [], path
        assert [(i.reason, i.path) for i in issues] == [("parse_failed", path)], path
