import secrets

N = 0xB640000002A3A6F1D603AB4FF58EC74449F2934B18EA8BEEE56EE19CD69ECF25


def number(data: bytes) -> int:
    return int.from_bytes(data, "big")


def scalar(k: int) -> bytes:
    return (k % N).to_bytes(32, "big")


def forge(oracle) -> tuple[bytes, bytes]:
    info = oracle.info()
    sig1, sig2 = info["signature_1"], info["signature_2"]
    h1, S1 = number(sig1[:32]), sig1[32:]
    h2, S2 = number(sig2[:32]), sig2[32:]

    # Alice signed both messages with the same nonce r:
    #     S1 = [r - h1]ds_A        S2 = [r - h2]ds_A
    # Subtract the two points, and the unknown r cancels:
    #     S1 - S2 = [(r - h1) - (r - h2)]ds_A = [h2 - h1]ds_A
    # The point -S2 is [-1]S2, and scalar(-1) is N - 1.
    difference = oracle.g1_add(S1, oracle.g1_mul(scalar(-1), S2))

    # Divide by h2 - h1, which means: multiply by its inverse mod N.
    # What comes out is Alice's signing key, a point and not a number.
    ds_A = oracle.g1_mul(scalar(pow(h2 - h1, -1, N)), difference)

    # Sign the target as Alice's own software does: a new nonce r,
    # h = H2(M || g^r), then S = [r - h]ds_A.
    r = secrets.randbelow(N - 1) + 1
    h = number(oracle.compute_h(info["target"], scalar(r)))
    S = oracle.g1_mul(scalar(r - h), ds_A)
    return info["target"], scalar(h) + S
