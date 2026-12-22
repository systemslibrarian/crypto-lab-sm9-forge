# N is the order of the group G1. Every number in a signature is a number mod N.
N = 0xB640000002A3A6F1D603AB4FF58EC74449F2934B18EA8BEEE56EE19CD69ECF25


def number(data: bytes) -> int:
    """32 bytes, most significant byte first, as a whole number."""
    return int.from_bytes(data, "big")


def scalar(k: int) -> bytes:
    """A whole number mod N as 32 bytes, most significant byte first. scalar(-1) is N - 1."""
    return (k % N).to_bytes(32, "big")


def forge(oracle) -> tuple[bytes, bytes]:
    info = oracle.info()
    # A signature is 97 bytes: the number h (32 bytes), then the point S (65 bytes: 04, x, y).
    sig1, sig2 = info["signature_1"], info["signature_2"]
    h1, S1 = number(sig1[:32]), sig1[32:]
    h2, S2 = number(sig2[:32]), sig2[32:]
    print("message 1:", info["message_1"])
    print("h1:", sig1[:32].hex())
    print("message 2:", info["message_2"])
    print("h2:", sig2[:32].hex())
    print("to forge: ", info["target"])

    # The free helpers:
    #   oracle.g1_add(P, Q)                    -> the point P + Q
    #   oracle.g1_mul(scalar(k), P)            -> the point [k]P
    #   oracle.compute_h(message, scalar(r))   -> h = H2(message || g^r) as 32 bytes
    # Alice's software signs a message M with a nonce r and her key ds_A:
    #   h = H2(M || g^r)   and   S = [r - h]ds_A
    #
    # TODO: find Alice's key ds_A, then sign info["target"] with it.
    # End with: return info["target"], scalar(h) + S
    # For now this returns Alice's first signature, which belongs to another message.
    return info["target"], sig1
