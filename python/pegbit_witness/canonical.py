"""Deterministic JSON serialization for PegBit Witness evidence."""

import json
from typing import Any


def canonical(value: Any, *, ensure_ascii: bool = True) -> str:
    """
    Keep Python's original ASCII escapes by default. Set ensure_ascii=False
    for literal Unicode in both keys and values, as in the TypeScript sample.

    1. Keys sorted lexicographically at all nesting levels.
    2. Numbers normalized: floats equal to integers are rendered without decimal tails (1.0 -> 1).
    3. No whitespace between tokens.
    4. -0.0 normalized to 0.
    """
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        if value == 0.0 or value == -0.0:
            return "0"
        if value.is_integer():
            return str(int(value))
        return str(value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=ensure_ascii)
    if isinstance(value, (list, tuple)):
        items = [canonical(item, ensure_ascii=ensure_ascii) for item in value]
        return f"[{','.join(items)}]"
    if isinstance(value, dict):
        filtered = {k: v for k, v in value.items() if v is not None}
        sorted_keys = sorted(filtered.keys())
        entries = [
            f"{json.dumps(k, ensure_ascii=ensure_ascii)}:{canonical(filtered[k], ensure_ascii=ensure_ascii)}"
            for k in sorted_keys
        ]
        return f"{{{','.join(entries)}}}"

    return json.dumps(value, separators=(',', ':'), sort_keys=True, ensure_ascii=ensure_ascii)
