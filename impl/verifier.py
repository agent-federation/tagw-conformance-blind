"""Independent verifier for the tagw.conformance/1 blind corpus."""
import base64
import hashlib
import json
import re
from datetime import datetime, timezone

from .jcs import CanonicalError, canonicalize
from .ed25519 import verify as ed25519_verify, spki_raw
from .pae import pae
from .strict_json import StrictJSONError, loads_strict

URN_RE = re.compile(r'urn:hash:sha256:[0-9a-f]{64}\Z')
BASIS_VALUES = {"declared", "verified_by_gateway",
                "verified_by_independent_verifier"}
PREDICATES = {"status_ok", "status_failed", "status_in",
              "authenticated_by_trusted_issuer", "claim_verified",
              "fresh_within", "no_conflict"}


def DS(tag):
    return tag.encode('utf-8') + b'\x00'


def H(tag, value):
    return hashlib.sha256(DS(tag) + canonicalize(value).encode('utf-8')).hexdigest()


def digest(tag, value):
    return "urn:hash:sha256:" + H(tag, value)


def urn(hex_digest):
    return "urn:hash:sha256:" + hex_digest


def parse_time(s):
    if not isinstance(s, str):
        raise ValueError("not a timestamp")
    if s.endswith('Z'):
        s = s[:-1] + '+00:00'
    t = datetime.fromisoformat(s)
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return t.astimezone(timezone.utc)


# ---------------------------------------------------------------- fingerprint

def fingerprint_vector(vec):
    inp = vec['input']
    req = inp['request']
    request_digest = digest('tagw.request.v1', {
        'task_ref': req['task_ref'],
        'target_ref': req['target_ref'],
        'invocations': req['invocations'],
        'policy_profile': req['policy_profile'],
        'include_wellknown_observation': req.get('include_wellknown_observation'),
    })
    manifest = sorted(inp['manifest_entries'], key=lambda e: (e['kind'], e['id']))
    manifest = [{'kind': e['kind'], 'id': e['id'], 'digest': e['digest']}
                for e in manifest]
    inputs_manifest_digest = digest('tagw.inputs-manifest.v1', manifest)
    temporal = inp['temporal']
    temporal_inputs_digest = digest('tagw.temporal-inputs.v1', {
        'evaluation_time': temporal['evaluation_time'],
        'clock_basis': {
            'source': temporal['clock_basis']['source'],
            'uncertainty_ms': temporal['clock_basis']['uncertainty_ms'],
            'health': temporal['clock_basis']['health'],
        },
        'revocation_as_of': [
            {'source_id': r['source_id'], 'as_of': r['as_of'],
             'head_digest': r['head_digest'], 'availability': r['availability']}
            for r in sorted(temporal['revocation_as_of'],
                            key=lambda r: r['source_id'])
        ],
    })
    rule_outcomes = sorted(inp['rule_outcomes'], key=lambda r: r['rule'])
    rule_outcome_digests = [
        digest('tagw.rule-outcome.v1', {
            'rule': r['rule'], 'status': r['status'],
            'basis': r['basis'], 'reason_code': r['reason_code'],
        }) for r in rule_outcomes
    ]
    body = {
        'schema': 'tagw.decision-fingerprint/1',
        'request_digest': request_digest,
        'evidence_digests': sorted(inp['evidence_digests']),
        'inputs_manifest_digest': inputs_manifest_digest,
        'trust_policy_digest': inp['trust_policy_digest'],
        'temporal_inputs_digest': temporal_inputs_digest,
        'policy_profile_digest': inp['policy_profile_digest'],
        'outcome': inp['outcome'],
        'rule_outcome_digests': rule_outcome_digests,
    }
    decision_fingerprint = urn(hashlib.sha256(
        DS('tagw.decision-fingerprint.v1') + canonicalize(body).encode()).hexdigest())
    event = inp['event']
    event_body = {
        'decision_fingerprint': decision_fingerprint,
        'event_time': event['event_time'],
        'evaluator_instance_id': event['evaluator_instance_id'],
        'nonce': event['nonce'],
    }
    evaluation_event_id = urn(hashlib.sha256(
        DS('tagw.evaluation-event.v1') + canonicalize(event_body).encode()).hexdigest())
    return {
        'request_digest': request_digest,
        'inputs_manifest_digest': inputs_manifest_digest,
        'temporal_inputs_digest': temporal_inputs_digest,
        'rule_outcome_digests': rule_outcome_digests,
        'decision_fingerprint': decision_fingerprint,
        'evaluation_event_id': evaluation_event_id,
    }


# -------------------------------------------------------------- record digest

def record_digest_vector(vec):
    canonical = canonicalize(vec['body'])
    return {
        'canonical': canonical,
        'digest': digest(vec['tag'], vec['body']),
    }


# ------------------------------------------------------------------- temporal

def temporal_case(c):
    u = c.get('u_claim', 0)
    t_lo, t_hi = c['t_lo'], c['t_hi']
    allow, deny = True, False

    def cmp():
        nonlocal allow, deny
        if not allow_ok:
            allow = False
        if deny_ok:
            deny = True

    if 'not_before' in c:
        nb = c['not_before']
        allow_ok = t_lo >= nb + u
        deny_ok = t_hi < nb
        cmp()
    if 'not_after' in c:
        na = c['not_after']
        allow_ok = t_hi + u < na
        deny_ok = t_lo >= na
        cmp()
    if 'max_age' in c:
        obs, ma = c['observed_at'], c['max_age']
        allow_ok = t_hi - (obs - u) <= ma
        deny_ok = t_lo - (obs + u) > ma
        cmp()
    if 'revocation' in c:
        r = c['revocation']
        if r == 'effective_before':
            deny = True
        elif r == 'unavailable':
            allow = False
        elif r == 'effective_after':
            pass
        else:
            allow = False

    if deny:
        verdict = 'DENY'
    elif allow:
        verdict = 'ALLOW'
    else:
        verdict = 'UNKNOWN'
    outcome = {'ALLOW': 'continue', 'DENY': 'rejected',
               'UNKNOWN': 'needs_review'}[verdict]
    return {'verdict': verdict, 'outcome': outcome}


# --------------------------------------------------------------------- policy

REQUIRED_CHECKS = ('contract', 'identity', 'provenance')


def policy_case(c):
    by_name = {}
    for chk in c['checks']:
        by_name.setdefault(chk['check'], []).append(chk['status'])
    need_review = False
    for name in REQUIRED_CHECKS:
        statuses = by_name.get(name)
        if not statuses:
            need_review = True
            continue
        uniq = set(statuses)
        if 'failed' in uniq:
            return 'rejected'
        if uniq != {'ok'}:
            need_review = True
    return 'needs_review' if need_review else 'accepted'


# ------------------------------------------------------------ profile validity

def _profile_errors(p):
    errors = []
    if not isinstance(p, dict):
        return ['profile']
    rules = p.get('rules')
    if not isinstance(rules, list):
        errors.append('rules')
        rules = []
    for i, r in enumerate(rules):
        if not isinstance(r, dict):
            errors.append('rules.%d' % i)
            continue
        req = r.get('requirement')
        if req not in ('required', 'optional'):
            errors.append('rules.%d.requirement' % i)
        pred = r.get('predicate')
        if not isinstance(pred, dict):
            errors.append('rules.%d.predicate' % i)
        else:
            keys = set(pred)
            if not keys or not keys <= {'status', 'values', 'predicate'}:
                errors.append('rules.%d.predicate' % i)
            elif 'status' in pred:
                if pred['status'] not in ('ok', 'failed'):
                    errors.append('rules.%d.predicate' % i)
            elif 'values' in pred:
                if not isinstance(pred['values'], list):
                    errors.append('rules.%d.predicate' % i)
        if req == 'required':
            if r.get('on_failed') != 'rejected':
                errors.append('rules.%d.on_failed' % i)
            if r.get('on_missing') != 'needs_review':
                errors.append('rules.%d.on_missing' % i)
        if 'waivable' in r and not isinstance(r['waivable'], bool):
            errors.append('rules.%d.waivable' % i)
    decision = p.get('decision')
    if not isinstance(decision, dict):
        errors.append('decision')
    else:
        if set(decision.get('outcomes') or []) != {'accepted', 'rejected',
                                                   'needs_review'}:
            errors.append('decision.outcomes')
        if decision.get('precedence') != ['rejected', 'needs_review',
                                          'accepted']:
            errors.append('decision.precedence')
        if decision.get('unknown') != 'needs_review':
            errors.append('decision.unknown')
    freshness = p.get('freshness')
    if not isinstance(freshness, dict):
        errors.append('freshness')
    else:
        per = freshness.get('per_evidence_type')
        if not isinstance(per, dict):
            errors.append('freshness.per_evidence_type')
        else:
            for name, f in per.items():
                if not isinstance(f, dict):
                    errors.append('freshness.per_evidence_type.%s' % name)
                    continue
                for k in ('on_missing', 'on_stale', 'on_unavailable'):
                    if f.get(k) != 'needs_review':
                        errors.append('freshness.per_evidence_type.%s.%s' % (name, k))
    conflict = p.get('conflict')
    if not isinstance(conflict, dict):
        errors.append('conflict')
    else:
        if conflict.get('default') != 'needs_review':
            errors.append('conflict.default')
        per = conflict.get('per_claim')
        if not isinstance(per, dict):
            errors.append('conflict.per_claim')
        else:
            for k, v in per.items():
                if v != 'needs_review':
                    errors.append('conflict.per_claim.%s' % k)
    if p.get('allow_operator_acceptance') not in (False, None):
        errors.append('allow_operator_acceptance')
    return errors


def profile_validity_case(base, case):
    p = json.loads(json.dumps(base))
    mutation = case.get('mutation', 'none')
    if mutation != 'none':
        rhs = mutation
        if '=' in mutation:
            path, raw = mutation.split('=', 1)
            try:
                value = json.loads(raw)
            except json.JSONDecodeError:
                value = raw
        else:
            path, value = mutation, None
        parts = path.split('.')
        cur = p
        for part in parts[:-1]:
            cur = cur[int(part)] if isinstance(cur, list) else cur[part]
        last = parts[-1]
        if isinstance(cur, list):
            cur[int(last)] = value
        else:
            cur[last] = value
    return {'valid': not _profile_errors(p)}


# ---------------------------------------------------------------- evidence ref

def _norm_digest_ok(d):
    return isinstance(d, str) and bool(URN_RE.match(d))


def _declared_role_errors(role, value, path, errors):
    if value is None:
        errors.append(path)
        return
    if not isinstance(value, dict):
        errors.append(path)
        return
    declared = value.get('declared')
    if not isinstance(declared, dict):
        errors.append(path + '.declared')
    else:
        fields = ('artifact', 'revision') if role == 'source' else ('id', 'revision')
        for f in fields:
            if not isinstance(declared.get(f), str) or not declared[f]:
                errors.append(path + '.declared.' + f)
    verified = value.get('verified')
    if not isinstance(verified, bool):
        errors.append(path + '.verified')
    basis = value.get('basis')
    if basis not in BASIS_VALUES:
        errors.append(path + '.basis')
    elif isinstance(verified, bool):
        if verified and basis == 'declared':
            errors.append(path + '.basis')
        if not verified and basis != 'declared':
            errors.append(path + '.basis')


def evidence_ref_case(c):
    ref = c['ref']
    errors = []
    if not isinstance(ref, dict):
        return {'errors': ['ref']}
    for f in ('evidence_type', 'version', 'source'):
        if not isinstance(ref.get(f), str) or not ref.get(f):
            errors.append(f)
    if not _norm_digest_ok(ref.get('digest')):
        errors.append('digest')
    prov = ref.get('provenance')
    if not isinstance(prov, dict):
        errors.append('provenance')
    else:
        _declared_role_errors('source', prov.get('source'),
                              'provenance.source', errors)
        _declared_role_errors('adapter', prov.get('adapter'),
                              'provenance.adapter', errors)
    return {'errors': errors}


# ------------------------------------------------------------- decision record

def _req_string(obj, key, path, errors, urn_value=False):
    v = obj.get(key) if isinstance(obj, dict) else None
    if not isinstance(v, str) or not v:
        errors.append(path)
    elif urn_value and not _norm_digest_ok(v):
        errors.append(path)


def decision_record_case(c):
    rec = c['record']
    canonical = canonicalize(rec)
    canonical_sha256 = 'sha256:' + hashlib.sha256(canonical.encode()).hexdigest()
    errors = []
    if not isinstance(rec, dict):
        return {'canonical_sha256': canonical_sha256,
                'validation': {'errors': ['record']}}
    if not isinstance(rec.get('schema'), str) or not rec.get('schema'):
        errors.append('schema')
    _req_string(rec, 'decision_fingerprint', 'decision_fingerprint', errors,
                urn_value=True)
    _req_string(rec, 'evaluation_event_id', 'evaluation_event_id', errors,
                urn_value=True)
    req = rec.get('request')
    if not isinstance(req, dict):
        errors.append('request')
    else:
        for f in ('task_ref', 'target_ref'):
            _req_string(req, f, 'request.' + f, errors)
        _req_string(req, 'invocation_digest', 'request.invocation_digest', errors,
                    urn_value=True)
        pp = req.get('policy_profile')
        if not isinstance(pp, dict):
            errors.append('request.policy_profile')
        else:
            for f in ('id', 'revision'):
                _req_string(pp, f, 'request.policy_profile.' + f, errors)
            _req_string(pp, 'digest', 'request.policy_profile.digest', errors,
                        urn_value=True)
    ev = rec.get('evidence')
    if not isinstance(ev, list):
        errors.append('evidence')
    else:
        for i, item in enumerate(ev):
            path = 'evidence.%d' % i
            if not isinstance(item, dict):
                errors.append(path)
                continue
            for f in ('evidence_type', 'source_revision'):
                _req_string(item, f, path + '.' + f, errors)
            _req_string(item, 'digest', path + '.digest', errors, urn_value=True)
    _req_string(rec, 'inputs_manifest_digest', 'inputs_manifest_digest', errors,
                urn_value=True)
    _req_string(rec, 'trust_policy_digest', 'trust_policy_digest', errors,
                urn_value=True)
    if 'review_snapshot_digest' in rec:
        _req_string(rec, 'review_snapshot_digest', 'review_snapshot_digest',
                    errors, urn_value=True)
    temporal = rec.get('temporal')
    if not isinstance(temporal, dict):
        errors.append('temporal')
    else:
        _req_string(temporal, 'evaluation_time', 'temporal.evaluation_time', errors)
        cb = temporal.get('clock_basis')
        if not isinstance(cb, dict):
            errors.append('temporal.clock_basis')
        else:
            for f in ('source', 'health'):
                _req_string(cb, f, 'temporal.clock_basis.' + f, errors)
            if not isinstance(cb.get('uncertainty_ms'), int):
                errors.append('temporal.clock_basis.uncertainty_ms')
        if not isinstance(temporal.get('per_item_claims_used'), list):
            errors.append('temporal.per_item_claims_used')
        _req_string(temporal, 'freshness_policy_digest',
                    'temporal.freshness_policy_digest', errors, urn_value=True)
        if not isinstance(temporal.get('revocation_as_of'), list):
            errors.append('temporal.revocation_as_of')
    evaluator = rec.get('evaluator')
    if not isinstance(evaluator, dict):
        errors.append('evaluator')
    else:
        for f in ('id', 'version', 'cb_revision', 'uia_revision',
                  'runtime_version'):
            _req_string(evaluator, f, 'evaluator.' + f, errors)
        _req_string(evaluator, 'implementation_digest',
                    'evaluator.implementation_digest', errors, urn_value=True)
    if rec.get('outcome') not in ('accepted', 'rejected', 'needs_review'):
        errors.append('outcome')
    ros = rec.get('rule_outcomes')
    if not isinstance(ros, list):
        errors.append('rule_outcomes')
    else:
        for i, r in enumerate(ros):
            path = 'rule_outcomes.%d' % i
            if not isinstance(r, dict):
                errors.append(path)
                continue
            for f in ('rule', 'status', 'basis', 'reason_code'):
                _req_string(r, f, path + '.' + f, errors)
    for f in ('reasons', 'limitations', 'conflicts'):
        if not isinstance(rec.get(f), list):
            errors.append(f)
    auth = rec.get('authorization')
    if not isinstance(auth, dict):
        errors.append('authorization')
    else:
        if auth.get('is_authorization') is not False:
            errors.append('authorization.is_authorization')
        _req_string(auth, 'note', 'authorization.note', errors)
    return {'canonical_sha256': canonical_sha256,
            'validation': {'errors': errors}}


# ------------------------------------------------------------ correction witness

def _has_cycle(edges):
    graph = {}
    for a, b in edges:
        graph.setdefault(a, []).append(b)
    state = {}

    def visit(n):
        s = state.get(n, 0)
        if s == 1:
            return True
        if s == 2:
            return False
        state[n] = 1
        for m in graph.get(n, []):
            if visit(m):
                return True
        state[n] = 2
        return False

    return any(visit(n) for n in list(graph))


def correction_witness_case(c):
    if c['w_seq'] <= c['r_seq']:
        return {'ok': False, 'reason': 'witness_order_invalid'}
    if c['w_seq'] >= c['correction_seq']:
        return {'ok': False, 'reason': 'witness_not_available_at_correction'}
    s = c['correction_seq']
    for corr in c.get('prior_corrections', []):
        if corr.get('correction_seq', 0) < s and \
                c['w_record_id'] in corr.get('covered_record_ids', []):
            return {'ok': False, 'reason': 'witness_not_trusted'}
    if not (c['w_time'] + c['w_uncertainty'] < c['r_time']):
        return {'ok': False, 'reason': 'witness_not_trusted'}
    if _has_cycle(c.get('evidence_dependencies', [])):
        return {'ok': False, 'reason': 'circular_evidence'}
    return {'ok': True}


# --------------------------------------------------------- binding attestation

def binding_attestation_case(vec, c):
    body = c['body']
    computed = digest('tagw.binding-attestation.v1', body)
    result = {'digest': computed, 'status': 'unverifiable'}
    reason = None

    def fail(code):
        nonlocal reason
        if reason is None:
            reason = code
        result['status'] = 'unverifiable'
        result['reason'] = reason
        return result

    if computed != c.get('claimed_digest'):
        return fail('correction_unverifiable')
    authority = c.get('authority')
    if not isinstance(authority, dict):
        return fail('correction_unverifiable')
    sig = c.get('attestation_signature')
    if not isinstance(sig, dict):
        return fail('correction_unverifiable')
    if sig.get('key_id') != authority.get('key_id'):
        return fail('correction_unverifiable')
    if authority.get('algorithm') != 'Ed25519' or \
            sig.get('algorithm') != 'Ed25519':
        return fail('correction_unverifiable')
    if sig.get('signed_payload_type') != vec['payloadType']:
        return fail('correction_unverifiable')
    try:
        pub = spki_raw(authority['public_key'])
        signature = base64.b64decode(sig['signature'])
        sig_ok = ed25519_verify(pub, signature,
                               pae(vec['payloadType'], canonicalize(body)))
    except Exception:
        sig_ok = False
    if not sig_ok:
        return fail('report_authentication_invalid')
    if body.get('attester_id') != authority.get('attester_id') or \
            body.get('attester_domain') != authority.get('domain'):
        return fail('correction_unverifiable')
    if body.get('subject_id') not in authority.get('adapter_ids', []) or \
            body.get('subject_revision') not in authority.get('adapter_revisions', []) or \
            body.get('evidence_type') not in authority.get('authorized_evidence_types', []):
        return fail('correction_unverifiable')
    try:
        issued = parse_time(body.get('issued_at'))
        nb = parse_time(authority.get('not_before'))
        na = parse_time(authority.get('not_after'))
        evalt = parse_time(c.get('evaluation_time'))
        revoked = authority.get('revoked_at')
        revoked = parse_time(revoked) if revoked else None
    except Exception:
        return fail('correction_unverifiable')
    if not (nb <= issued < na):
        return fail('correction_unverifiable')
    if not (nb <= evalt < na):
        return fail('correction_unverifiable')
    if revoked is not None and evalt >= revoked:
        return fail('correction_unverifiable')
    result['status'] = 'verified'
    return result


# --------------------------------------------------------------- snapshot auth

def snapshot_auth_case(c):
    body = c['body']
    computed = digest('tagw.trust-config-snapshot.v1', body)
    att = c.get('attestation') or {}
    authority = c.get('authority') or {}
    chain = c.get('chain_records') or []
    head = c.get('anchored_head')

    def out(status):
        return {'digest': computed, 'status': status}

    if att.get('key_id') != authority.get('key_id'):
        return out('unknown')
    if att.get('algorithm') != 'Ed25519' or authority.get('algorithm') != 'Ed25519':
        return out('unknown')
    if att.get('signed_payload_type') != 'application/vnd.tagw.trust-snapshot.v1+json':
        return out('unknown')
    try:
        pub = spki_raw(authority['public_key'])
        sig = base64.b64decode(att['signature'])
        ok = ed25519_verify(pub, sig, pae(att['signed_payload_type'],
                                         canonicalize(body)))
    except Exception:
        ok = False
    if not ok:
        return out('unknown')
    if 'trust-config' not in authority.get('scopes', []):
        return out('unknown')
    issued_by = body.get('issued_by') or {}
    if issued_by.get('domain') != authority.get('domain') or \
            issued_by.get('key_id') != authority.get('key_id'):
        return out('unknown')
    try:
        issued_at = parse_time(body.get('issued_at'))
        nb = parse_time(authority.get('not_before'))
        na = parse_time(authority.get('not_after'))
        evalt = parse_time(c.get('evaluation_time'))
        target = parse_time(c.get('target_time'))
        revoked = authority.get('revoked_at')
        revoked = parse_time(revoked) if revoked else None
    except Exception:
        return out('unknown')
    # key validity at attestation time and current usability
    if not (nb <= issued_at < na):
        return out('expired')
    if not (nb <= evalt < na):
        return out('expired')
    if revoked is not None and evalt >= revoked:
        return out('revoked')
    # chain from pinned genesis to protected head
    by_digest = {r['digest']: r for r in chain}
    on_chain = set()
    cur = head
    while cur is not None and cur not in on_chain and cur in by_digest:
        on_chain.add(cur)
        cur = by_digest[cur].get('previous_snapshot_digest')
    if computed not in on_chain:
        return out('trust_snapshot_rollback')
    # effective interval selection and equivocation
    effective = [d for d in on_chain
                 if parse_time(by_digest[d]['effective_from']) <= target <
                 parse_time(by_digest[d]['effective_until'])]
    if len(effective) > 1:
        return out('trust_snapshot_equivocation')
    if computed not in effective:
        return out('unknown')
    return out('valid')
