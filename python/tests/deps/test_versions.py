from pluginspector.deps.versions import pep440_key, semver_key


def _lt(key, a: str, b: str) -> bool:  # type: ignore[no-untyped-def]
    ka, kb = key(a), key(b)
    assert ka is not None and kb is not None, (a, b)
    return bool(ka < kb)


def test_semver_order() -> None:
    assert _lt(semver_key, "1.2.3", "1.10.0")
    assert _lt(semver_key, "1.0.0-beta", "1.0.0")
    assert _lt(semver_key, "1.0.0-alpha.1", "1.0.0-alpha.beta")
    assert _lt(semver_key, "1.0.0-2", "1.0.0-11")
    assert semver_key("v1.2.3") == semver_key("1.2.3")
    assert semver_key("1.2.3+build.5") == semver_key("1.2.3")
    assert _lt(semver_key, "0", "0.0.1")
    assert semver_key("not a version") is None


def test_pep440_order() -> None:
    order = ["1.0.dev1", "1.0a1", "1.0rc1", "1.0", "1.0.post1", "1.1"]
    for a, b in zip(order, order[1:], strict=False):
        assert _lt(pep440_key, a, b), (a, b)
    assert _lt(pep440_key, "3.0", "2!1.0")
    assert pep440_key("1.0") == pep440_key("1.0.0")
    assert pep440_key("1.0-1") == pep440_key("1.0.post1")
    assert pep440_key("banana") is None
