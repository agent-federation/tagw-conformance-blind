"""Build output.json for the tagw.conformance/1 blind corpus."""
import json
import os
import sys

from .jcs import CanonicalError, canonicalize
from .strict_json import StrictJSONError, loads_strict
from .pae import pae
from . import verifier as V

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INPUTS = os.path.join(HERE, 'inputs')

HANDLERS = {
    'fingerprint-vector': V.fingerprint_vector,
    'record-digest-vector': V.record_digest_vector,
    'temporal-cases': None,
    'policy-cases': None,
    'profile-validity-cases': None,
    'canonical-cases': None,
    'strict-json-cases': None,
    'pae-cases': None,
    'binding-attestation-cases': None,
    'snapshot-auth-cases': None,
    'evidence-ref-cases': None,
    'decision-record-cases': None,
    'correction-witness-cases': None,
}


def process(vec):
    kind = vec['kind']
    vid = vec['id']
    out = {}
    if kind == 'fingerprint-vector':
        out[vid] = V.fingerprint_vector(vec)
    elif kind == 'record-digest-vector':
        out[vid] = V.record_digest_vector(vec)
    elif kind == 'temporal-cases':
        for c in vec['cases']:
            out[vid + '.' + c['id']] = V.temporal_case(c)
    elif kind == 'policy-cases':
        for c in vec['cases']:
            out[vid + '.' + c['id']] = V.policy_case(c)
    elif kind == 'profile-validity-cases':
        for c in vec['cases']:
            out[vid + '.' + c['id']] = V.profile_validity_case(vec['base'], c)
    elif kind == 'canonical-cases':
        for c in vec['cases']:
            key = vid + '.' + c['id']
            try:
                if 'rawValue' in c:
                    value = loads_strict(c['rawValue'])
                else:
                    value = c['value']
                out[key] = {'canonical': canonicalize(value)}
            except (CanonicalError, StrictJSONError) as e:
                out[key] = {'error': e.reason}
    elif kind == 'strict-json-cases':
        for c in vec['cases']:
            key = vid + '.' + c['id']
            try:
                loads_strict(c['rawText'])
                out[key] = {'ok': True}
            except StrictJSONError as e:
                out[key] = {'error': e.reason}
    elif kind == 'pae-cases':
        for c in vec['cases']:
            out[vid + '.' + c['id']] = pae(c['payloadType'],
                                          c['payload']).hex()
    elif kind == 'binding-attestation-cases':
        for c in vec['cases']:
            out[vid + '.' + c['id']] = V.binding_attestation_case(vec, c)
    elif kind == 'snapshot-auth-cases':
        for c in vec['cases']:
            out[vid + '.' + c['id']] = V.snapshot_auth_case(c)
    elif kind == 'evidence-ref-cases':
        for c in vec['cases']:
            out[vid + '.' + c['id']] = V.evidence_ref_case(c)
    elif kind == 'decision-record-cases':
        for c in vec['cases']:
            out[vid + '.' + c['id']] = V.decision_record_case(c)
    elif kind == 'correction-witness-cases':
        for c in vec['cases']:
            out[vid + '.' + c['id']] = V.correction_witness_case(c)
    else:
        raise SystemExit('unknown kind: ' + kind)
    return out


def main():
    results = {}
    for name in sorted(os.listdir(INPUTS)):
        if not name.endswith('.json'):
            continue
        with open(os.path.join(INPUTS, name), 'r', encoding='utf-8') as f:
            vec = json.load(f)
        results.update(process(vec))
    import subprocess
    try:
        commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'],
                                         cwd=HERE, text=True).strip()
    except Exception:
        commit = 'unknown'
    doc = {
        'corpus_version': 'tagw.conformance/1',
        'implementation': {
            'language': 'python',
            'runtime': 'Python ' + sys.version.split()[0],
            'commit': commit,
        },
        'results': results,
    }
    with open(os.path.join(HERE, 'output.json'), 'w', encoding='utf-8') as f:
        json.dump(doc, f, ensure_ascii=False, indent=2, sort_keys=True)
        f.write('\n')


if __name__ == '__main__':
    main()
