"""One guarded way to run a tree-sitter parse: a time cap, a depth cap, a broken-parse cap."""

from __future__ import annotations

import time

from tree_sitter import Language, Parser, Tree

MAX_ERROR_RATIO = 0.30
_CHUNK = 65536


def parse(language: Language, text: str, timeout_ms: int, max_depth: int | None) -> Tree | None:
    """None on timeout, on a tree deeper than ``max_depth``, or when errors cover > 30% of it."""
    data = text.encode("utf-8", errors="replace")
    deadline = time.monotonic() + timeout_ms / 1000
    parser = Parser(language)
    try:
        # A bytes source ignores progress_callback, so the source is read in chunks.
        tree = parser.parse(
            lambda offset, _point: data[offset : offset + _CHUNK],
            progress_callback=lambda *_: time.monotonic() > deadline,
        )
    except ValueError:  # cancelled by the progress callback
        return None
    if tree is None:
        return None
    # Re-bind the tree to the bytes: node.text on a callback-parsed tree re-reads the source
    # through the callback (about 40x slower). Reusing old_tree makes this pass cheap.
    tree = parser.parse(data, old_tree=tree)
    if not data.strip():
        return tree
    error_bytes = 0
    cursor = tree.walk()
    depth = 0
    while True:
        node = cursor.node
        broken = node is not None and (node.is_error or node.is_missing)
        if broken and node is not None:
            error_bytes += node.end_byte - node.start_byte
        if not broken and cursor.goto_first_child():
            depth += 1
            if max_depth is not None and depth > max_depth:
                return None
            continue
        while not cursor.goto_next_sibling():
            if not cursor.goto_parent():
                return None if error_bytes > MAX_ERROR_RATIO * len(data) else tree
            depth -= 1
