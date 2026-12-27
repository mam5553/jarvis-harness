"""Strict JSON boundary validation; reject unknown fields and duplicate keys."""

import hashlib
import json


def encode(data):
    return json.dumps(
        data, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    )


def digest(data):
    return hashlib.sha256(encode(data).encode("utf8")).hexdigest()


def parse(raw):
    def pairs(items):
        result = {}
        for k, v in items:
            if k in result:
                raise ValueError("duplicate key")
            result[k] = v
        return result

    def invalid(_):
        raise ValueError("nonfinite number")

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def object_fields(data, fields):
    if type(data) is not dict or set(data) != set(fields):
        raise ValueError("unexpected JSON fields")
    return data


def string(value, limit=4000):
    if type(value) is not str or not value.strip() or len(value) > limit:
        raise ValueError("invalid string")
    return value


def strings(value, limit=20):
    if type(value) is not list or not 1 <= len(value) <= limit:
        raise ValueError("invalid string list")
    for entry in value:
        string(entry)
    return value


def integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("integer out of bounds")
    return value


def boolean(value):
    if type(value) is not bool:
        raise ValueError("invalid boolean")
    return value


def compact_size(data):
    # Conservative token budget for JSON text without a provider-specific tokenizer.
    return len(encode(data).encode("utf8"))
