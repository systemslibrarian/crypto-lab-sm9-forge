"""SM9 signatures in pure Python, for this classroom game only.

This is a small and slow teaching version of the SM9 digital signature: SM3, the hash H2, the
curves G1 and G2 of GM/T 0044.5 clause 3.1, the R-ate pairing and the signing and verifying
steps. It is not constant time and it is not for real use. tests/test_kit.py checks it against
the worked example printed in GM/T 0044.5-2016 Annex A.

Arithmetic:
    F_q12 is written as polynomials in w with w^12 = -2. The standard's tower uses
    u^2 = -2, v^2 = u and w^3 = v, so u = w^6 and v = w^3.
    G1 is y^2 = x^3 + 5 over F_q. G2 is the twist y^2 = x^3 + 5u over F_q2, where an F_q2
    value is a pair (a0, a1) meaning a0 + a1*u. Points are affine pairs; None is infinity.
"""

q = 0xB640000002A3A6F1D603AB4FF58EC74521F2934B1A7AEEDBE56F9B27E351457D
N = 0xB640000002A3A6F1D603AB4FF58EC74449F2934B18EA8BEEE56EE19CD69ECF25
T = 0x600000000058F98A
P1 = (
    0x93DE051D62BF718FF5ED0704487D01D6E1E4086909DC3280E8C4E4817C66DDDD,
    0x21FE8DDA4F21E607631065125C395BBC1C1C00CBFA6024350C464CD70A3EA616,
)
# The standard prints each F_q2 value as (a1, a0); here they are stored as (a0, a1).
P2 = (
    (0x3722755292130B08D2AAB97FD34EC120EE265948D19C17ABF9B7213BAF82D65B,
     0x85AEF3D078640C98597B6027B441A01FF1DD2C190F5E93C454806C11D8806141),
    (0xA7CF28D519BE3DA65F3170153D278FF247EFBA98A71A08116215BBA5C999A7C7,
     0x17509B092E845C1266BA0D262CBEE6ED0736A96FA347C8BD856DC76B84EBEB96),
)
HID_SIGN = 1

# ---------------------------------------------------------------- SM3 (GB/T 32905)

_IV = (0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600, 0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E)
_MASK = 0xFFFFFFFF


def _rotl(x, n):
    n %= 32
    return ((x << n) | (x >> (32 - n))) & _MASK


def _compress(v, block):
    w = [int.from_bytes(block[i:i + 4], "big") for i in range(0, 64, 4)]
    for j in range(16, 68):
        x = w[j - 16] ^ w[j - 9] ^ _rotl(w[j - 3], 15)
        w.append((x ^ _rotl(x, 15) ^ _rotl(x, 23)) ^ _rotl(w[j - 13], 7) ^ w[j - 6])
    a, b, c, d, e, f, g, h = v
    for j in range(64):
        t = 0x79CC4519 if j < 16 else 0x7A879D8A
        a12 = _rotl(a, 12)
        ss1 = _rotl((a12 + e + _rotl(t, j)) & _MASK, 7)
        ss2 = ss1 ^ a12
        if j < 16:
            ff, gg = a ^ b ^ c, e ^ f ^ g
        else:
            ff, gg = (a & b) | (a & c) | (b & c), (e & f) | (~e & g)
        tt1 = (ff + d + ss2 + (w[j] ^ w[j + 4])) & _MASK
        tt2 = (gg + h + ss1 + w[j]) & _MASK
        d, c, b, a = c, _rotl(b, 9), a, tt1
        h, g, f, e = g, _rotl(f, 19), e, tt2 ^ _rotl(tt2, 9) ^ _rotl(tt2, 17)
    return tuple(x ^ y for x, y in zip(v, (a, b, c, d, e, f, g, h)))


def sm3(data):
    """The SM3 hash of some bytes: 32 bytes."""
    data = bytes(data)
    padded = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + (8 * len(data)).to_bytes(8, "big")
    v = _IV
    for i in range(0, len(padded), 64):
        v = _compress(v, padded[i:i + 64])
    return b"".join(x.to_bytes(4, "big") for x in v)


def _hash_to_range(prefix, data):
    """H1 and H2 of GM/T 0044: two SM3 calls, 40 bytes, reduced into [1, N - 1]."""
    z = bytes([prefix]) + bytes(data)
    ha = sm3(z + (1).to_bytes(4, "big")) + sm3(z + (2).to_bytes(4, "big"))[:8]
    return int.from_bytes(ha, "big") % (N - 1) + 1


def h1(data):
    return _hash_to_range(1, data)


def h2(data):
    return _hash_to_range(2, data)


# ---------------------------------------------------------------- F_q2 = F_q[u] / (u^2 + 2)

def f2_add(a, b):
    return (a[0] + b[0]) % q, (a[1] + b[1]) % q


def f2_sub(a, b):
    return (a[0] - b[0]) % q, (a[1] - b[1]) % q


def f2_mul(a, b):
    return (a[0] * b[0] - 2 * a[1] * b[1]) % q, (a[0] * b[1] + a[1] * b[0]) % q


def f2_scale(a, k):
    return a[0] * k % q, a[1] * k % q


def f2_inv(a):
    norm = pow((a[0] * a[0] + 2 * a[1] * a[1]) % q, -1, q)
    return a[0] * norm % q, -a[1] * norm % q


def f2_conj(a):
    return a[0], -a[1] % q


# ---------------------------------------------------------------- F_q12 = F_q[w] / (w^12 + 2)

ONE12 = (1,) + (0,) * 11


def f12_mul(a, b):
    c = [0] * 23
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                if y:
                    c[i + j] += x * y
    return tuple((c[i] - 2 * c[i + 12]) % q for i in range(11)) + (c[11] % q,)


def f12_sqr(a):
    c = [0] * 23
    for i, x in enumerate(a):
        if x:
            c[2 * i] += x * x
            double = 2 * x
            for j in range(i + 1, 12):
                if a[j]:
                    c[i + j] += double * a[j]
    return tuple((c[i] - 2 * c[i + 12]) % q for i in range(11)) + (c[11] % q,)


def f12_pow(a, k):
    result = ONE12
    for bit in bin(k)[2:]:
        result = f12_sqr(result)
        if bit == "1":
            result = f12_mul(result, a)
    return result


# w^q = w * (-2)^((q - 1) / 12), because q = 1 mod 12. So the Frobenius map multiplies the
# coefficient of w^i by GAMMA^i.
GAMMA = pow(-2 % q, (q - 1) // 12, q)
_FROBENIUS = [pow(GAMMA, i, q) for i in range(12)]


def f12_frobenius(a, times=1):
    for _ in range(times):
        a = tuple(x * g % q for x, g in zip(a, _FROBENIUS))
    return a


def f12_inv(a):
    """1/a = (a^q * a^(q^2) * ... * a^(q^11)) / norm(a), and the norm lies in F_q."""
    others = ONE12
    conjugate = a
    for _ in range(11):
        conjugate = f12_frobenius(conjugate)
        others = f12_mul(others, conjugate)
    norm = f12_mul(others, a)
    assert all(x == 0 for x in norm[1:]) and norm[0] != 0
    scale = pow(norm[0], -1, q)
    return tuple(x * scale % q for x in others)


def f12_to_bytes(a):
    """384 bytes in the order GM/T 0044.5 prints an F_q12 value, the order that H2 hashes."""
    order = [i + 3 * j + 6 * k for i in (2, 1, 0) for j in (1, 0) for k in (1, 0)]
    return b"".join(a[n].to_bytes(32, "big") for n in order)


# ---------------------------------------------------------------- G1: y^2 = x^3 + 5 over F_q

def g1_on_curve(p):
    x, y = p
    return 0 <= x < q and 0 <= y < q and (y * y - x * x * x - 5) % q == 0


def g1_neg(p):
    return None if p is None else (p[0], -p[1] % q)


def g1_add(p, r):
    if p is None:
        return r
    if r is None:
        return p
    (x1, y1), (x2, y2) = p, r
    if x1 == x2:
        if (y1 + y2) % q == 0:
            return None
        slope = 3 * x1 * x1 * pow(2 * y1, -1, q) % q
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, q) % q
    x3 = (slope * slope - x1 - x2) % q
    return x3, (slope * (x1 - x3) - y1) % q


def g1_mul(k, p):
    result = None
    for bit in bin(k % N)[2:]:
        result = g1_add(result, result)
        if bit == "1":
            result = g1_add(result, p)
    return result


def g1_to_bytes(p):
    """The uncompressed form: the byte 04, then x and y, 32 bytes each."""
    return b"\x04" + p[0].to_bytes(32, "big") + p[1].to_bytes(32, "big")


# ---------------------------------------------------------------- G2: y^2 = x^3 + 5u over F_q2

def g2_add(p, r):
    if p is None:
        return r
    if r is None:
        return p
    (x1, y1), (x2, y2) = p, r
    if x1 == x2:
        if f2_add(y1, y2) == (0, 0):
            return None
        slope = f2_mul(f2_scale(f2_mul(x1, x1), 3), f2_inv(f2_scale(y1, 2)))
    else:
        slope = f2_mul(f2_sub(y2, y1), f2_inv(f2_sub(x2, x1)))
    x3 = f2_sub(f2_sub(f2_mul(slope, slope), x1), x2)
    return x3, f2_sub(f2_mul(slope, f2_sub(x1, x3)), y1)


def g2_mul(k, p):
    result = None
    for bit in bin(k % N)[2:]:
        result = g2_add(result, result)
        if bit == "1":
            result = g2_add(result, p)
    return result


# ---------------------------------------------------------------- the R-ate pairing e: G2 x G1 -> GT

# A twist point (x, y) is the point (x * w^-2, y * w^-3) of E(F_q12). The Frobenius map of
# E(F_q12), moved back to the twist, conjugates both coordinates and scales them by
# GAMMA^-2 and GAMMA^-3.
_PI_X = pow(GAMMA, -2, q)
_PI_Y = pow(GAMMA, -3, q)


def _pi(point):
    x, y = point
    return f2_scale(f2_conj(x), _PI_X), f2_scale(f2_conj(y), _PI_Y)


def _line(t, r, p):
    """The line through t and r (the tangent when t == r), at p, multiplied by w^3.

    l = y_P - y_T - slope * (x_P - x_T) with x_T = x * w^-2, y_T = y * w^-3, slope = s * w^-1.
    Times w^3 that is (s*x - y) + (-s * x_P) * w^2 + y_P * w^3, and every factor dropped
    lies in a subfield that the final exponentiation removes.
    """
    (xt, yt), (xr, yr) = t, r
    if t == r:
        slope = f2_mul(f2_scale(f2_mul(xt, xt), 3), f2_inv(f2_scale(yt, 2)))
    else:
        slope = f2_mul(f2_sub(yr, yt), f2_inv(f2_sub(xr, xt)))
    a = f2_sub(f2_mul(slope, xt), yt)
    xp, yp = p
    line = [0] * 12
    line[0], line[6] = a
    line[2], line[8] = -slope[0] * xp % q, -slope[1] * xp % q
    line[3] = yp
    return tuple(line)


def _hard_part(f):
    """f^((q^4 - q^2 + 1) / N) for f in the cyclotomic subgroup, where 1/f = f^(q^6).

    (q^4 - q^2 + 1) / N = l0 + l1*q + l2*q^2 + q^3 with l2 = 6t^2 + 1,
    l1 = -36t^3 - 18t^2 - 12t + 1 and l0 = -36t^3 - 30t^2 - 18t - 2 (tests/test_kit.py checks
    this). The three powers are taken together, one squaring per bit.
    """
    bases = (f12_frobenius(f, 6), f12_frobenius(f, 7), f12_frobenius(f, 2))
    exponents = (36 * T ** 3 + 30 * T ** 2 + 18 * T + 2, 36 * T ** 3 + 18 * T ** 2 + 12 * T - 1, 6 * T ** 2 + 1)
    table = [ONE12] * 8
    for mask in range(1, 8):
        low = mask & -mask
        table[mask] = f12_mul(table[mask ^ low], bases[low.bit_length() - 1])
    result = ONE12
    for bit in range(max(e.bit_length() for e in exponents) - 1, -1, -1):
        result = f12_sqr(result)
        mask = sum(1 << i for i, e in enumerate(exponents) if e >> bit & 1)
        if mask:
            result = f12_mul(result, table[mask])
    return f12_mul(result, f12_frobenius(f, 3))


def pairing(r, p):
    """e(R, P) for R in G2 and P in G1: the R-ate pairing with a = 6t + 2 (GM/T 0044.1)."""
    f, t = ONE12, r
    for bit in bin(6 * T + 2)[3:]:
        f = f12_mul(f12_sqr(f), _line(t, t, p))
        t = g2_add(t, t)
        if bit == "1":
            f = f12_mul(f, _line(t, r, p))
            t = g2_add(t, r)
    r1 = _pi(r)
    r2 = _pi(r1)
    r2 = (r2[0], f2_sub((0, 0), r2[1]))  # -pi^2(R)
    f = f12_mul(f, _line(t, r1, p))
    t = g2_add(t, r1)
    f = f12_mul(f, _line(t, r2, p))
    # Final exponentiation by (q^12 - 1) / N = (q^6 - 1)(q^2 + 1) * (q^4 - q^2 + 1) / N.
    f = f12_mul(f12_frobenius(f, 6), f12_inv(f))
    f = f12_mul(f12_frobenius(f, 2), f)
    return _hard_part(f)


# ---------------------------------------------------------------- keys, signing and verifying

def master_public_key(ks):
    """Ppub-s = [ks]P2, GM/T 0044.2 clause 5.3."""
    return g2_mul(ks, P2)


def extract(ks, identity, hid=HID_SIGN):
    """ds_A = [ks / (H1(ID || hid) + ks)]P1, or None when t1 = 0."""
    t1 = (h1(identity + bytes([hid])) + ks) % N
    if t1 == 0:
        return None
    return g1_mul(ks * pow(t1, -1, N) % N, P1)


def signing_hash(message, r, g):
    """h = H2(M || g^r, N): the signing step that hashes the message with w = g^r."""
    return h2(bytes(message) + f12_to_bytes(f12_pow(g, r)))


def sign(message, ds, g, r):
    """Signing with the nonce r. Returns (h, S), or None when r - h = 0 mod N."""
    h = signing_hash(message, r, g)
    l = (r - h) % N
    if l == 0:
        return None
    return h, g1_mul(l, ds)


def verify(message, identity, h, s, ppub, g, hid=HID_SIGN):
    """GM/T 0044.2 clause 7.1. Returns None when the signature is accepted, else the step that refused."""
    if not 1 <= h <= N - 1:
        return "H-OUT-OF-RANGE"
    if s is None:
        return "S-AT-INFINITY"
    if not g1_on_curve(s):
        return "S-NOT-ON-CURVE"
    point = g2_add(g2_mul(h1(identity + bytes([hid])), P2), ppub)
    w = f12_mul(pairing(point, s), f12_pow(g, h))
    return None if h2(bytes(message) + f12_to_bytes(w)) == h else "HASH-MISMATCH"
