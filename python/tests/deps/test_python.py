from pluginspector.deps.python import (
    normalize_pypi,
    read_poetry_lock,
    read_pyproject,
    read_requirements,
    read_uv_lock,
)

HEX = "a" * 64


def _by_name(deps):  # type: ignore[no-untyped-def]
    return {d.name: d for d in deps}


def _no_files(path: str) -> str | None:
    return None


def test_normalize_pypi() -> None:
    assert normalize_pypi("Foo_Bar.baz") == "foo-bar-baz"


def test_requirements_pins_and_ranges() -> None:
    text = "Foo_Bar==1.2.3\nbaz>=2\n# c\nqux[extra]==0.1 ; python_version>'3'\n\n"
    deps, issues = read_requirements("requirements.txt", text, _no_files)
    assert issues == []
    d = _by_name(deps)
    assert set(d) == {"foo-bar", "baz", "qux"}
    assert d["foo-bar"].version == "1.2.3"
    assert d["baz"].version is None
    assert d["baz"].requirement == ">=2"
    assert d["qux"].version == "0.1"
    assert all(x.ecosystem == "PyPI" and x.direct for x in deps)


def test_requirements_sources() -> None:
    text = (
        "git+https://example.invalid/r.git@v1#egg=r\n"
        "https://example.invalid/p-1.0-py3-none-any.whl\n"
        "-e ./local\n"
        f"pinned==1.0 --hash=sha256:{HEX}\n"
        "named @ https://example.invalid/n.tar.gz\n"
    )
    deps, _ = read_requirements("requirements.txt", text, _no_files)
    d = _by_name(deps)
    assert d["r"].source == "git"
    assert d["r"].location == "git+https://example.invalid/r.git@v1#egg=r"
    assert d["p"].source == "url"
    assert d["./local"].source == "path"
    assert d["pinned"].integrity == f"sha256:{HEX}"
    assert d["named"].source == "url"


def test_requirements_includes_follow_inside_root() -> None:
    files = {
        "other.txt": "b==2\n-r requirements.txt\n",
        "requirements.txt": "a==1\n-r other.txt\n-c missing.txt\n",
    }
    deps, issues = read_requirements("requirements.txt", files["requirements.txt"], files.get)
    assert {(x.name, x.version, x.declared_in) for x in deps} == {
        ("a", "1", "requirements.txt"),
        ("b", "2", "other.txt"),
    }
    assert [(i.reason, i.path) for i in issues] == [("unresolved_include", "missing.txt")]


def test_pyproject_pep621_and_poetry() -> None:
    text = """
[project]
dependencies = ["a==1.0", "b>=2"]
[project.optional-dependencies]
dev = ["c==3"]
[tool.poetry.dependencies]
python = "^3.12"
d = "1.4.0"
e = {git = "https://example.invalid/e.git"}
[tool.poetry.group.test.dependencies]
f = "^1"
"""
    deps, issues = read_pyproject("pyproject.toml", text)
    assert issues == []
    d = _by_name(deps)
    assert set(d) == {"a", "b", "c", "d", "e", "f"}
    assert d["a"].version == "1.0"
    assert d["c"].dev is True
    assert d["d"].version == "1.4.0"
    assert d["e"].source == "git"
    assert d["f"].dev is True
    assert d["f"].version is None


def test_uv_and_poetry_locks() -> None:
    uv = f"""
version = 1
[[package]]
name = "a"
version = "1.0"
source = {{ registry = "https://pypi.org/simple" }}
sdist = {{ url = "https://files.pythonhosted.org/a.tar.gz", hash = "sha256:{HEX}" }}
[[package]]
name = "g"
version = "0.1"
source = {{ git = "https://example.invalid/g.git?rev=v1#abc" }}
[[package]]
name = "me"
version = "0.0.0"
source = {{ editable = "." }}
"""
    deps, issues = read_uv_lock("uv.lock", uv)
    assert issues == []
    d = _by_name(deps)
    assert set(d) == {"a", "g"}
    assert d["a"].version == "1.0"
    assert d["a"].integrity == f"sha256:{HEX}"
    assert d["g"].source == "git"
    poetry = f"""
[[package]]
name = "Requests"
version = "2.31.0"
files = [{{file = "r.whl", hash = "sha256:{HEX}"}}]
[[package]]
name = "dev-only"
version = "1.0"
category = "dev"
"""
    deps, issues = read_poetry_lock("poetry.lock", poetry)
    assert issues == []
    d = _by_name(deps)
    assert d["requests"].version == "2.31.0"
    assert d["requests"].integrity == f"sha256:{HEX}"
    assert d["dev-only"].dev is True


def test_bad_toml_is_issue() -> None:
    for reader, path in ((read_pyproject, "pyproject.toml"), (read_uv_lock, "uv.lock")):
        deps, issues = reader(path, "[project\n")
        assert deps == []
        assert [(i.reason, i.path) for i in issues] == [("parse_failed", path)]
