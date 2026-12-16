"""Self-checks for the independent verifier (no hidden corpus values used)."""
import json
import os

from .jcs import CanonicalError, canonicalize
from .pae import pae
from .strict_json import StrictJSONError, loads_strict
from . import verifier as V

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load(name):
    with open(os.path.join(HERE, 'inputs', name), encoding='utf-8') as f:
        return json.load(f)


def expect_error(fn, reason):
    try:
        fn()
    except (CanonicalError, StrictJSONError) as e:
        assert e.reason == reason, (e.reason, reason)
    else:
        raise AssertionError('expected ' + reason)


def main():
    # Section 7.5.1 checkable fixture: fingerprint and event identity are also
    # embedded in the DecisionRecord / decision-log vectors.
    fp = V.fingerprint_vector(load('fingerprint-001.json'))
    assert fp['request_digest'] == \
        'urn:hash:sha256:393e85428284ac3d051aa739048ef5e4455d04ce5145bde8fbfc5455b09c06f0'
    assert fp['decision_fingerprint'] == \
        'urn:hash:sha256:b1a2893db4d5b1520edd1b2f178ffb9105be37d0fc8bd03796c901428b373654'
    assert fp['evaluation_event_id'] == \
        'urn:hash:sha256:12324405d54254e6512ce03277ac739065b2e02c49f84f582bada4e82f30be83'

    # UTF-16 key ordering: U+10000 (D800 DC00) before U+FFFD.
    assert canonicalize({'\U00010000': 2, '\ufffd': 1}) == '{"\U00010000":2,"\ufffd":1}'
    expect_error(lambda: canonicalize('e\u0301'), 'not-nfc')
    expect_error(lambda: canonicalize('\ud800'), 'unpaired-surrogate')
    expect_error(lambda: canonicalize(2**53), 'unsafe-integer')

    expect_error(lambda: loads_strict('{"x":1,"x":2}'), 'duplicate-key')
    expect_error(lambda: loads_strict('1.0'), 'non-integer-number')
    expect_error(lambda: loads_strict('1e0'), 'non-integer-number')
    expect_error(lambda: loads_strict('9007199254740992'), 'unsafe-integer')
    assert loads_strict('{"a":1}') == {'a': 1}

    assert pae('', '').hex() == '445353457631203020203020'

    # Snapshot body digest equals the chain head recorded by the fixture.
    snap = load('snapshot-auth-001.json')['cases'][0]
    assert V.digest('tagw.trust-config-snapshot.v1', snap['body']) == \
        snap['anchored_head']

    print('selftest: ok')


if __name__ == '__main__':
    main()
