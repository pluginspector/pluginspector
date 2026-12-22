from pluginspector.utils.similarity import damerau_levenshtein, skeleton


def test_damerau_levenshtein() -> None:
    assert damerau_levenshtein("ab", "ba") == 1
    assert damerau_levenshtein("kitten", "sitting") == 3
    assert damerau_levenshtein("", "abc") == 3
    assert damerau_levenshtein("same", "same") == 0


def test_skeleton() -> None:
    assert skeleton("0penai") == "openai"
    assert skeleton("сlaude") == "claude"
    assert skeleton("Claude-Plugins_Official") == "claudepluginsofficial"
    assert skeleton("vvebsite") == "website"
    assert skeleton("rnicrosoft") == "microsoft"
