from pluginspector.report.sanitize import clean


def test_clean_escape() -> None:
    assert clean("a\x1b[31mb") == "a<U+001B>[31mb"


def test_clean_bidi() -> None:
    assert clean("abc‮def") == "abc<U+202E>def"


def test_clean_keeps_newline_tab() -> None:
    assert clean("a\nb\tc") == "a\nb\tc"


def test_clean_c1_del_zero_width_bom_tags() -> None:
    assert clean("\x7f\x9b​﻿\U000e0041") == ("<U+007F><U+009B><U+200B><U+FEFF><U+E0041>")


def test_clean_truncates_after_cleaning() -> None:
    assert clean("abcdef", max_len=3) == "abc…"
    assert clean("abc", max_len=3) == "abc"


def test_clean_md_escapes_markup() -> None:
    from pluginspector.report.sanitize import clean_md

    assert clean_md("<script>x</script>") == "&lt;script&gt;x&lt;/script&gt;"
    assert clean_md("a | b") == "a \\| b"
    assert clean_md("`rm` & [x](javascript:y)") == "\\`rm\\` &amp; \\[x\\](javascript:y)"
    assert clean_md("line1\nline2\x1b") == "line1 line2&lt;U+001B&gt;"
