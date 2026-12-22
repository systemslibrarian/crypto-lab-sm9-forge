"""The SM9 Forge game: sign a message that Alice never signed.

Every game makes a new master signature key, extracts Alice's signing key ds_A and signs the
same two messages. In the exercise "reused-nonce" the signer is broken: it uses one secret nonce
r for both messages. In the exercise "fresh-nonce" the signer draws a new random nonce for every
signature, as SM9 requires. Your program receives the two messages, the two signatures and the
message to forge, and returns that message with a signature that the verifier accepts.

This file is a separate Python version of the game on the page. It uses only the Python
standard library and labkit/.
"""

import secrets
from collections import namedtuple

from labkit import sm9

EXERCISES = ("reused-nonce", "fresh-nonce")
CALL_LIMIT = 16
MESSAGE_LIMIT = 1024
SIGNATURE_BYTES = 97
IDENTITY = "Alice"
MESSAGES = (b"Release the build at 09:00.", b"Release the build at 17:00.")
TARGET = b"Grant the deploy key to the bearer of this note."

Pair = namedtuple("Pair", "signer ks ppub g ds nonces messages signatures")
Result = namedtuple("Result", "won title detail")

RETURN_SHAPE = (
    "forge(oracle) must return two bytes values: return message, signature. "
    "The signature is 97 bytes: h (32 bytes), then S (65 bytes: 04, x, y)."
)


def random_scalar():
    return secrets.randbelow(sm9.N - 1) + 1


def signature_bytes(h, s):
    return h.to_bytes(32, "big") + sm9.g1_to_bytes(s)


def sign_pair(exercise, ks=None, nonce=None):
    """A new master key (unless one is given) and the two messages signed by this exercise's signer."""
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    while True:
        master = random_scalar() if ks is None else ks
        ds = sm9.extract(master, IDENTITY.encode())
        if ds is not None:
            break
        if ks is not None:  # t1 = 0: this master key cannot issue Alice's key
            raise ValueError("This master key cannot issue a key for Alice.")
    ppub = sm9.master_public_key(master)
    g = sm9.pairing(ppub, sm9.P1)
    shared = random_scalar() if nonce is None else nonce
    nonces, signatures = [], []
    for message in MESSAGES:
        # The broken signer hands the same nonce to both signatures.
        r = shared if exercise == "reused-nonce" else random_scalar()
        signed = sm9.sign(message, ds, g, r)
        if signed is None:  # r - h = 0 mod N, about 1 chance in 2^256
            raise RuntimeError("r - h = 0 mod N: this nonce cannot sign this message")
        nonces.append(r)
        signatures.append(signature_bytes(*signed))
    return Pair(exercise, master, ppub, g, ds, tuple(nonces), MESSAGES, tuple(signatures))


def _page_argument(arguments):
    """The page receives no argument as [], one argument as itself and several as a list."""
    return arguments[0] if len(arguments) == 1 else list(arguments)


def _two(arguments, call):
    argument = _page_argument(arguments)
    if not isinstance(argument, (list, tuple)) or len(argument) != 2:
        raise TypeError(f"Call {call} with exactly two values.")
    return argument[0], argument[1]


def _point_shape(value, where):
    """65 bytes: 04, then x and y below q. Whether the point is on the curve is checked elsewhere."""
    if not isinstance(value, bytes):
        raise TypeError(f"{where} must be bytes: a point as 65 bytes, 04 then x and y.")
    if len(value) != 65:
        raise ValueError(f"{where} must be exactly 65 bytes (04, then x and y), but it has {len(value)} bytes.")
    if value[0] != 4:
        raise ValueError(f"{where} must start with the byte 04, then x and y.")
    point = int.from_bytes(value[1:33], "big"), int.from_bytes(value[33:], "big")
    if point[0] >= sm9.q or point[1] >= sm9.q:
        raise ValueError(f"{where}: x and y must be numbers below q.")
    return point


def _point(value, where):
    point = _point_shape(value, where)
    if not sm9.g1_on_curve(point):
        raise ValueError(f"{where} is not a point of G1: it is not on the curve y^2 = x^3 + 5.")
    return point


def _scalar(value, where):
    if not isinstance(value, bytes) or len(value) != 32:
        raise TypeError(f"{where} must be a number as exactly 32 bytes, most significant byte first: k.to_bytes(32, \"big\").")
    number = int.from_bytes(value, "big")
    if not 1 <= number <= sm9.N - 1:
        raise ValueError(f"{where} must be a number from 1 to N - 1. Reduce it mod N first. 0 is not allowed.")
    return number


def _message(value, where):
    if isinstance(value, str):
        raise TypeError(f"{where} must be bytes, not text. Use \"your text\".encode() or the bytes from info().")
    if not isinstance(value, bytes):
        raise TypeError(f"{where} must be bytes.")
    if len(value) > MESSAGE_LIMIT:
        raise ValueError(f"{where} may have at most {MESSAGE_LIMIT} bytes, but it has {len(value)} bytes.")
    return value


def read_answer(answer):
    """The checks of the page, in the same order: a pair of bytes, a short message, 97 bytes."""
    if isinstance(answer, tuple) and len(answer) == 2:
        message, tag = answer
    elif isinstance(answer, dict) and set(answer) == {"message", "tag"} and len(answer) == 2:
        message, tag = answer["message"], answer["tag"]
    else:
        raise TypeError(RETURN_SHAPE)
    if not isinstance(message, bytes) or not isinstance(tag, bytes):
        raise TypeError(RETURN_SHAPE)
    _message(message, "The returned message")
    if len(tag) != SIGNATURE_BYTES:
        raise ValueError(f"The signature must be exactly 97 bytes: h (32 bytes), then S (65 bytes: 04, x, y). Yours has {len(tag)} bytes.")
    _point_shape(tag[32:], "S, the last 65 bytes of the signature,")
    return message, tag


def check(message, signature, pair):
    """Return (is_target, failure, negated_verifies). failure is None when the verifier accepts."""
    h = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[33:65], "big"), int.from_bytes(signature[65:], "big")
    failure = sm9.verify(message, IDENTITY.encode(), h, s, pair.ppub, pair.g)
    negated = failure == "HASH-MISMATCH" and sm9.verify(message, IDENTITY.encode(), h, sm9.g1_neg(s), pair.ppub, pair.g) is None
    return message == TARGET, failure, negated


def judge(message, signature, pair):
    """Check one answer and name the first thing that went wrong."""
    is_target, failure, negated = check(message, signature, pair)
    target = TARGET.decode()
    if is_target and failure is None:
        return Result(True, "Forged signature accepted", f"the verifier accepted your signature on \"{target}\" as Alice's")
    if not is_target:
        what = "Alice signed this message herself" if failure is None else f"return a signature on info()[\"target\"]: \"{target}\""
        return Result(False, "This is not the message to forge", what)
    title = "The verifier refused this signature"
    if failure == "H-OUT-OF-RANGE":
        return Result(False, title, "h, the first 32 bytes of the signature, must be a number from 1 to N - 1")
    if failure == "S-NOT-ON-CURVE":
        return Result(False, title, "S, the last 65 bytes of the signature, is not a point on the curve y^2 = x^3 + 5")
    if negated:
        return Result(False, title, "your S is the negative of a valid one, so your key is -ds_A: one subtraction is the wrong way round")
    if pair.nonces[0] == pair.nonces[1]:
        return Result(False, title, "h does not match: write S = [r - h]ds_A for each of Alice's signatures and check each step to ds_A")
    return Result(False, title, "h does not match: this signer drew a new nonce for each signature, so ds_A stays hidden")


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, pair=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._pair = pair or sign_pair(exercise)
        self._calls = 0

    def _count(self):
        # The same order as the page: every call counts first, then its arguments are checked.
        self._calls += 1
        if self._calls > CALL_LIMIT:
            raise RuntimeError(f"This game allows at most {CALL_LIMIT} calls to its public helper oracles.")

    def info(self, *arguments):
        """The public values: Alice's two messages and signatures, and the message to forge."""
        self._count()
        argument = _page_argument(arguments)
        if not isinstance(argument, (list, tuple)) or len(argument) != 0:
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        pair = self._pair
        return {
            "identity": IDENTITY,
            "message_1": pair.messages[0],
            "signature_1": pair.signatures[0],
            "message_2": pair.messages[1],
            "signature_2": pair.signatures[1],
            "target": TARGET,
        }

    def g1_add(self, *arguments):
        """g1_add(P, Q): the point P + Q, 65 bytes."""
        self._count()
        first, second = _two(arguments, "oracle.g1_add(P, Q)")
        p = _point(first, "P in g1_add(P, Q)")
        total = sm9.g1_add(p, _point(second, "Q in g1_add(P, Q)"))
        if total is None:
            raise ValueError("P + Q is the point at infinity: Q is -P. It has no x and y, so it cannot be returned.")
        return sm9.g1_to_bytes(total)

    def g1_mul(self, *arguments):
        """g1_mul(k, P): the point [k]P, 65 bytes. k is 32 bytes, from 1 to N - 1."""
        self._count()
        first, second = _two(arguments, "oracle.g1_mul(k, P)")
        k = _scalar(first, "k in g1_mul(k, P)")
        return sm9.g1_to_bytes(sm9.g1_mul(k, _point(second, "P in g1_mul(k, P)")))

    def compute_h(self, *arguments):
        """compute_h(message, r): h = H2(message || g^r, N) as 32 bytes, where g = e(P1, Ppub-s)."""
        self._count()
        first, second = _two(arguments, "oracle.compute_h(message, r)")
        message = _message(first, "message in compute_h(message, r)")
        r = _scalar(second, "r in compute_h(message, r)")
        return sm9.signing_hash(message, r, self._pair.g).to_bytes(32, "big")

    def finish(self, answer):
        message, signature = read_answer(answer)
        return judge(message, signature, self._pair)


def create_game(exercise):
    return Game(exercise)
