"""Paper-conformant SSI-PSI group/hash-to-curve profile.

Profile: RFC 9380 P256_XMD:SHA-256_SSWU_RO_
Domain separation: SSI-PSI-v1-P256_XMD:SHA-256_SSWU_RO_

This module intentionally avoids runtime DH-prime generation. It uses a fixed,
standardized prime-order group and validates received points before use.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import secrets
from typing import Optional, Tuple

Point = Optional[Tuple[int, int]]

SUITE_ID = "P256_XMD:SHA-256_SSWU_RO_"
DST = b"SSI-PSI-v1-P256_XMD:SHA-256_SSWU_RO_"
TEST_VECTOR_DST = b"QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_"

P = 2**256 - 2**224 + 2**192 + 2**96 - 1
A = (-3) % P
B = int("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)
N = int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
Z = (-10) % P
L = 48


def _inv0(x: int) -> int:
    x %= P
    return 0 if x == 0 else pow(x, P - 2, P)


def _sgn0(x: int) -> int:
    return x & 1


def _is_square(x: int) -> bool:
    x %= P
    return x == 0 or pow(x, (P - 1) // 2, P) == 1


def _sqrt_mod(x: int) -> int:
    y = pow(x % P, (P + 1) // 4, P)
    if (y * y) % P != x % P:
        raise ValueError("not a quadratic residue")
    return y


def expand_message_xmd(msg: bytes, dst: bytes, len_in_bytes: int) -> bytes:
    b_in_bytes = 32
    s_in_bytes = 64
    ell = (len_in_bytes + b_in_bytes - 1) // b_in_bytes
    if ell > 255 or len_in_bytes > 65535 or len(dst) > 255:
        raise ValueError("invalid XMD input length")
    dst_prime = dst + bytes([len(dst)])
    z_pad = bytes(s_in_bytes)
    lib = len_in_bytes.to_bytes(2, "big")
    b0 = hashlib.sha256(z_pad + msg + lib + b"\x00" + dst_prime).digest()
    b1 = hashlib.sha256(b0 + b"\x01" + dst_prime).digest()
    blocks = [b1]
    prev = b1
    for i in range(2, ell + 1):
        x = bytes(a ^ b for a, b in zip(b0, prev))
        prev = hashlib.sha256(x + bytes([i]) + dst_prime).digest()
        blocks.append(prev)
    return b"".join(blocks)[:len_in_bytes]


def hash_to_field(msg: bytes, count: int, dst: bytes = DST) -> list[int]:
    uniform = expand_message_xmd(msg, dst, count * L)
    return [
        int.from_bytes(uniform[i * L : (i + 1) * L], "big") % P
        for i in range(count)
    ]


def _curve_rhs(x: int) -> int:
    return (x * x % P * x + A * x + B) % P


def _map_to_curve_simple_swu(u: int) -> Tuple[int, int]:
    u %= P
    zu2 = Z * (u * u % P) % P
    tv = (zu2 * zu2 + zu2) % P
    tv_inv = _inv0(tv)
    x1 = ((-B * _inv0(A)) % P) * ((1 + tv_inv) % P) % P
    if tv_inv == 0:
        x1 = B * _inv0(Z * A % P) % P
    gx1 = _curve_rhs(x1)
    x2 = zu2 * x1 % P
    gx2 = _curve_rhs(x2)
    if _is_square(gx1):
        x, y = x1, _sqrt_mod(gx1)
    else:
        x, y = x2, _sqrt_mod(gx2)
    if _sgn0(u) != _sgn0(y):
        y = (-y) % P
    return x, y


def _affine_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = ((3 * x1 * x1 + A) * _inv0(2 * y1)) % P
    else:
        lam = ((y2 - y1) * _inv0(x2 - x1)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return x3, y3


def hash_to_curve(msg: bytes, dst: bytes = DST) -> Tuple[int, int]:
    """RFC 9380 hash_to_curve for P256_XMD:SHA-256_SSWU_RO_."""
    u0, u1 = hash_to_field(msg, 2, dst)
    q0 = _map_to_curve_simple_swu(u0)
    q1 = _map_to_curve_simple_swu(u1)
    point = _affine_add(q0, q1)  # h_eff = 1 for P-256
    if point is None:
        raise RuntimeError("unexpected point at infinity")
    return point


# Scalar multiplication uses OpenSSL when libcrypto is available.  A pure-Python
# Jacobian fallback keeps the artifact portable (including Windows environments
# where ctypes.util.find_library("crypto") may not resolve the bundled DLL).
NID_X9_62_prime256v1 = 415
_lib = None
_GROUP = None
_CTX = None
try:
    _crypto_name = ctypes.util.find_library("crypto")
    if _crypto_name:
        _lib = ctypes.CDLL(_crypto_name)
        _lib.EC_GROUP_new_by_curve_name.argtypes = [ctypes.c_int]
        _lib.EC_GROUP_new_by_curve_name.restype = ctypes.c_void_p
        _lib.EC_POINT_new.argtypes = [ctypes.c_void_p]
        _lib.EC_POINT_new.restype = ctypes.c_void_p
        _lib.EC_POINT_free.argtypes = [ctypes.c_void_p]
        _lib.BN_CTX_new.restype = ctypes.c_void_p
        _lib.BN_bin2bn.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
        _lib.BN_bin2bn.restype = ctypes.c_void_p
        _lib.BN_free.argtypes = [ctypes.c_void_p]
        _lib.BN_bn2binpad.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int]
        _lib.BN_bn2binpad.restype = ctypes.c_int
        _lib.EC_POINT_set_affine_coordinates.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        _lib.EC_POINT_set_affine_coordinates.restype = ctypes.c_int
        _lib.EC_POINT_get_affine_coordinates.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        _lib.EC_POINT_get_affine_coordinates.restype = ctypes.c_int
        _lib.EC_POINT_mul.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        _lib.EC_POINT_mul.restype = ctypes.c_int
        _GROUP = _lib.EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1)
        _CTX = _lib.BN_CTX_new()
        if not _GROUP or not _CTX:
            _lib = _GROUP = _CTX = None
except (OSError, AttributeError):
    _lib = _GROUP = _CTX = None


def _bn_from_int(v: int):
    raw = v.to_bytes(32, "big")
    buf = ctypes.create_string_buffer(raw)
    return _lib.BN_bin2bn(buf, len(raw), None)


def _int_from_bn(bn) -> int:
    out = ctypes.create_string_buffer(32)
    if _lib.BN_bn2binpad(bn, out, 32) != 32:
        raise RuntimeError("BN_bn2binpad failed")
    return int.from_bytes(out.raw, "big")


def is_valid_point(point: Point) -> bool:
    if point is None:
        return False
    x, y = point
    if not (0 <= x < P and 0 <= y < P):
        return False
    return (y * y - _curve_rhs(x)) % P == 0


def _jac_double(p):
    if p is None or p[1] == 0:
        return None
    x1, y1, z1 = p
    yy = y1 * y1 % P
    yyyy = yy * yy % P
    zz = z1 * z1 % P
    s = 4 * x1 * yy % P
    m = (3 * x1 * x1 + A * zz * zz) % P
    x3 = (m * m - 2 * s) % P
    y3 = (m * (s - x3) - 8 * yyyy) % P
    z3 = 2 * y1 * z1 % P
    return (x3, y3, z3)


def _jac_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1, z1 = p
    x2, y2, z2 = q
    z1z1 = z1 * z1 % P
    z2z2 = z2 * z2 % P
    u1 = x1 * z2z2 % P
    u2 = x2 * z1z1 % P
    s1 = y1 * z2 * z2z2 % P
    s2 = y2 * z1 * z1z1 % P
    if u1 == u2:
        if s1 != s2:
            return None
        return _jac_double(p)
    h = (u2 - u1) % P
    i = (2 * h) * (2 * h) % P
    j = h * i % P
    r = 2 * (s2 - s1) % P
    v = u1 * i % P
    x3 = (r * r - j - 2 * v) % P
    y3 = (r * (v - x3) - 2 * s1 * j) % P
    z3 = ((z1 + z2) * (z1 + z2) - z1z1 - z2z2) * h % P
    return (x3, y3, z3)


def _jac_to_affine(p):
    if p is None:
        return None
    x, y, z = p
    zi = pow(z, P - 2, P)
    zi2 = zi * zi % P
    return (x * zi2 % P, y * zi2 * zi % P)


def _scalar_mul_python(point: Tuple[int, int], scalar: int) -> Tuple[int, int]:
    acc = None
    base = (point[0], point[1], 1)
    k = scalar
    while k:
        if k & 1:
            acc = _jac_add(acc, base)
        base = _jac_double(base)
        k >>= 1
    result = _jac_to_affine(acc)
    if result is None:
        raise RuntimeError("unexpected point at infinity")
    return result


def _scalar_mul_openssl(point: Tuple[int, int], scalar: int) -> Tuple[int, int]:
    pin = _lib.EC_POINT_new(_GROUP)
    pout = _lib.EC_POINT_new(_GROUP)
    xbn = _bn_from_int(point[0])
    ybn = _bn_from_int(point[1])
    kbn = _bn_from_int(scalar)
    ox = _lib.BN_bin2bn(b"\x00" * 32, 32, None)
    oy = _lib.BN_bin2bn(b"\x00" * 32, 32, None)
    try:
        if _lib.EC_POINT_set_affine_coordinates(_GROUP, pin, xbn, ybn, _CTX) != 1:
            raise ValueError("invalid input point")
        if _lib.EC_POINT_mul(_GROUP, pout, None, pin, kbn, _CTX) != 1:
            raise RuntimeError("EC_POINT_mul failed")
        if _lib.EC_POINT_get_affine_coordinates(_GROUP, pout, ox, oy, _CTX) != 1:
            raise RuntimeError("failed to obtain affine coordinates")
        return (_int_from_bn(ox), _int_from_bn(oy))
    finally:
        for bn in (xbn, ybn, kbn, ox, oy):
            _lib.BN_free(bn)
        _lib.EC_POINT_free(pin)
        _lib.EC_POINT_free(pout)


def scalar_mul(point: Tuple[int, int], scalar: int) -> Tuple[int, int]:
    if not is_valid_point(point):
        raise ValueError("invalid P-256 point")
    scalar %= N
    if scalar == 0:
        raise ValueError("zero scalar is not permitted")
    result = _scalar_mul_openssl(point, scalar) if _lib is not None else _scalar_mul_python(point, scalar)
    if not is_valid_point(result):
        raise RuntimeError("scalar multiplication returned invalid point")
    return result


def backend_name() -> str:
    return "openssl" if _lib is not None else "python-fallback"

def random_scalar() -> int:
    return secrets.randbelow(N - 1) + 1


def serialize_compressed(point: Tuple[int, int]) -> bytes:
    if not is_valid_point(point):
        raise ValueError("invalid P-256 point")
    x, y = point
    return bytes([2 | (y & 1)]) + x.to_bytes(32, "big")


def deserialize_compressed(data: bytes) -> Tuple[int, int]:
    if len(data) != 33 or data[0] not in (2, 3):
        raise ValueError("invalid compressed P-256 encoding")
    x = int.from_bytes(data[1:], "big")
    if x >= P:
        raise ValueError("x-coordinate out of range")
    rhs = _curve_rhs(x)
    if not _is_square(rhs):
        raise ValueError("encoding is not a curve point")
    y = _sqrt_mod(rhs)
    if (y & 1) != (data[0] & 1):
        y = (-y) % P
    point = (x, y)
    if not is_valid_point(point):
        raise ValueError("invalid P-256 point")
    return point


def self_test() -> None:
    # RFC 9380 Appendix J.1.1, empty-message test vector.
    point = hash_to_curve(b"", TEST_VECTOR_DST)
    expected = (
        int("2c15230b26dbc6fc9a37051158c95b79656e17a1a920b11394ca91c44247d3e4", 16),
        int("8a7a74985cc5c776cdfe4b1f19884970453912e9d31528c060be9ab5c43e8415", 16),
    )
    if point != expected:
        raise AssertionError("RFC 9380 test vector mismatch")
    p = hash_to_curve(b"ssi-psi-self-test")
    a, b = random_scalar(), random_scalar()
    if scalar_mul(scalar_mul(p, a), b) != scalar_mul(scalar_mul(p, b), a):
        raise AssertionError("commutative re-exponentiation test failed")
