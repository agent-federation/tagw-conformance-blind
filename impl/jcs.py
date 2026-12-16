"""RFC 8785 JCS canonicalization with TAGW v1 pre-validation."""
import math
import unicodedata

class CanonicalError(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason

MAX_SAFE = 2**53 - 1

def _check_string(s):
    # reject unpaired surrogates first: NFC cannot normalize them
    for ch in s:
        o = ord(ch)
        if 0xD800 <= o <= 0xDFFF:
            raise CanonicalError("unpaired-surrogate")
    if unicodedata.normalize("NFC", s) != s:
        raise CanonicalError("not-nfc")

def _check_int(n):
    if abs(n) > MAX_SAFE:
        raise CanonicalError("unsafe-integer")

def _escape(s):
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == '\\':
            out.append('\\\\')
        elif o < 0x20:
            if ch == '\b': out.append('\\b')
            elif ch == '\t': out.append('\\t')
            elif ch == '\n': out.append('\\n')
            elif ch == '\f': out.append('\\f')
            elif ch == '\r': out.append('\\r')
            else: out.append('\\u%04x' % o)
        else:
            out.append(ch)
    out.append('"')
    return ''.join(out)

def _sort_key(k):
    return k.encode('utf-16-be')

def _canon(v):
    if v is None:
        return 'null'
    if v is True:
        return 'true'
    if v is False:
        return 'false'
    if isinstance(v, str):
        _check_string(v)
        return _escape(v)
    if isinstance(v, int):
        _check_int(v)
        return str(v)
    if isinstance(v, float):
        raise CanonicalError("non-integer-number")
    if isinstance(v, list):
        return '[' + ','.join(_canon(x) for x in v) + ']'
    if isinstance(v, dict):
        for k in v:
            if not isinstance(k, str):
                raise CanonicalError("non-string-key")
            _check_string(k)
        return '{' + ','.join(_escape(k) + ':' + _canon(v[k])
                             for k in sorted(v, key=_sort_key)) + '}'
    raise CanonicalError("unsupported-type")

def canonicalize(v):
    return _canon(v)
