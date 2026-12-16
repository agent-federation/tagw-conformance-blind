"""Strict JSON text boundary per RFC Section 7.5.1."""
import json
import re

from .jcs import MAX_SAFE

_INT_RE = re.compile(r'-?(0|[1-9][0-9]*)\Z')

class StrictJSONError(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason

def _pairs(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise StrictJSONError("duplicate-key")
        d[k] = v
    return d

def _int(token):
    if not _INT_RE.match(token):
        raise StrictJSONError("non-integer-number")
    n = int(token)
    if abs(n) > MAX_SAFE:
        raise StrictJSONError("unsafe-integer")
    return n

def _float(token):
    raise StrictJSONError("non-integer-number")

def _constant(token):
    raise StrictJSONError("non-integer-number")

def loads_strict(text):
    try:
        return json.loads(text, object_pairs_hook=_pairs,
                          parse_int=_int, parse_float=_float,
                          parse_constant=_constant)
    except StrictJSONError:
        raise
    except json.JSONDecodeError as e:
        raise StrictJSONError("invalid-json")
