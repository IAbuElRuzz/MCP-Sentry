"""Strict, bounded JSON at configuration and protocol trust boundaries."""

import json
import math


def loads(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise ValueError("Duplicate JSON object key")
            value[key] = item
        return value

    def constant(_):
        raise ValueError("Non-finite JSON number")

    try:
        value = json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)
        pending = [(value, 0)]
        count = 0
        while pending:
            item, depth = pending.pop()
            if isinstance(item, float) and not math.isfinite(item):
                raise ValueError("Non-finite JSON number")
            count += 1
            if depth > 64 or count > 100_000:
                raise ValueError("JSON structural limit exceeded")
            if isinstance(item, dict):
                pending.extend((v, depth + 1) for v in item.values())
            elif isinstance(item, list):
                pending.extend((v, depth + 1) for v in item)
        return value
    except (ValueError, RecursionError, UnicodeError, OverflowError):
        raise ValueError("Invalid or over-limit JSON") from None
