"""Minimal pure-Python Ed25519 verification (RFC 8032)."""
import hashlib

p = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
d = (-121665 * pow(121666, p - 2, p)) % p
I = pow(2, (p - 1) // 4, p)

def _add(P, Q):
    # extended coordinates (X, Y, Z, T)
    X1, Y1, Z1, T1 = P
    X2, Y2, Z2, T2 = Q
    A = (Y1 - X1) * (Y2 - X2) % p
    B = (Y1 + X1) * (Y2 + X2) % p
    C = T1 * 2 * d % p * T2 % p
    D = Z1 * 2 * Z2 % p
    E = B - A
    F = D - C
    G = D + C
    H = B + A
    return (E * F % p, G * H % p, F * G % p, E * H % p)

def _mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = _add(Q, P)
        P = _add(P, P)
        s >>= 1
    return Q

def _recover_x(y, sign):
    if y >= p:
        return None
    x2 = (y * y - 1) * pow(d * y * y + 1, p - 2, p) % p
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0:
        x = x * I % p
    if (x * x - x2) % p != 0:
        return None
    if (x & 1) != sign:
        x = p - x
    return x

_By = 4 * pow(5, p - 2, p) % p
_Bx = _recover_x(_By, 0)
B = (_Bx, _By, 1, _Bx * _By % p)

def verify(public_key, signature, message):
    if len(signature) != 64 or len(public_key) != 32:
        return False
    A_enc = public_key
    Rs = signature[:32]
    S = int.from_bytes(signature[32:], "little")
    if S >= L:
        return False
    y = int.from_bytes(A_enc, "little") & ((1 << 255) - 1)
    sign = A_enc[31] >> 7
    x = _recover_x(y, sign)
    if x is None:
        return False
    A = (x, y, 1, x * y % p)
    Ry = int.from_bytes(Rs, "little") & ((1 << 255) - 1)
    Rsign = Rs[31] >> 7
    Rx = _recover_x(Ry, Rsign)
    if Rx is None:
        return False
    h = hashlib.sha512(Rs + A_enc + message).digest()
    k = int.from_bytes(h, "little") % L
    left = _mul(S, B)
    right = _add((Rx, Ry, 1, Rx * Ry % p), _mul(k, A))
    # normalize projective
    def norm(P):
        X, Y, Z, T = P
        zi = pow(Z, p - 2, p)
        return (X * zi % p, Y * zi % p)
    return norm(left) == norm(right)

def spki_raw(der_b64):
    import base64
    der = base64.b64decode(der_b64)
    return der[-32:]
