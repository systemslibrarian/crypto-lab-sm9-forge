"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import contextlib
import hashlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import sm9  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "sm9-forgery.json").read_text(encoding="utf-8"))
SOLUTION = (ROOT / "solutions" / "reused_nonce.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "reused_nonce.py").read_text(encoding="utf-8")
DIVISION = "scalar(pow(h2 - h1, -1, N))"
# The control: the solution without the division, so S1 - S2 itself is used as the key.
CONTROL = SOLUTION.replace(DIVISION, "scalar(1)")
TARGET = FIXTURE["target"].encode()
REFUSED = "The verifier refused this signature"


def number(hex_text):
    return int(hex_text, 16)


def raw(name):
    return bytes.fromhex(FIXTURE[name])


def scalar(value):
    return (value % sm9.N).to_bytes(32, "big")


def reused_pair():
    """The fixture's broken signer: the published Annex A master key and nonce, made by the kit."""
    return oracle.sign_pair("reused-nonce", number(FIXTURE["ks"]), number(FIXTURE["nonce"]))


def fresh_pair():
    return oracle.sign_pair("fresh-nonce", number(FIXTURE["ks"]))


def load(source):
    """Compile a program the way run_game.py does, from text instead of a file."""
    code = compile(source, "<program>", "exec")

    def start():
        namespace = {"__name__": "__student__"}
        exec(code, namespace)
        return namespace["forge"]

    return start


class CryptographyTests(unittest.TestCase):
    def test_sm3_gives_the_two_published_digests(self):
        # draft-sca-cfrg-sm3-02, appendix A.1 and A.2, the two examples of GB/T 32905-2016.
        self.assertEqual(sm9.sm3(b"abc").hex(), "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0")
        self.assertEqual(sm9.sm3(b"abcd" * 16).hex(), "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732")
        if "sm3" in hashlib.algorithms_available:  # OpenSSL's SM3, where this Python has it
            for size in (0, 55, 56, 64, 119, 1000):
                data = bytes(range(256)) * 4
                self.assertEqual(sm9.sm3(data[:size]), hashlib.new("sm3", data[:size]).digest())

    def test_the_published_annex_a_signature_is_reproduced(self):
        self.assertEqual((sm9.N, sm9.q), (number(FIXTURE["N"]), number(FIXTURE["q"])))
        self.assertTrue(sm9.g1_on_curve(sm9.P1))
        self.assertIsNone(sm9.g1_mul(sm9.N, sm9.P1))
        ks = number(FIXTURE["ks"])
        ds = sm9.extract(ks, b"Alice")
        self.assertEqual(sm9.g1_to_bytes(ds).hex(), FIXTURE["signer_key"])
        ppub = sm9.master_public_key(ks)
        g = sm9.pairing(ppub, sm9.P1)
        # h depends on all 384 bytes of w = e(P1, Ppub-s)^r, so a wrong pairing changes it.
        annex = FIXTURE["annex"]
        h, s = sm9.sign(annex["message"].encode(), ds, g, number(FIXTURE["nonce"]))
        self.assertEqual(oracle.signature_bytes(h, s).hex(), annex["signature"])
        self.assertIsNone(sm9.verify(annex["message"].encode(), b"Alice", h, s, ppub, g))
        self.assertEqual(sm9.verify(annex["message"].encode() + b"!", b"Alice", h, s, ppub, g), "HASH-MISMATCH")
        self.assertEqual(sm9.verify(annex["message"].encode(), b"Bob", h, s, ppub, g), "HASH-MISMATCH")

    def test_the_pairing_is_bilinear_and_the_shortcut_exponent_is_right(self):
        t = sm9.T
        q, n = sm9.q, sm9.N
        self.assertEqual((q ** 4 - q ** 2 + 1) // n,
                         -36 * t ** 3 - 30 * t ** 2 - 18 * t - 2
                         + (-36 * t ** 3 - 18 * t ** 2 - 12 * t + 1) * q + (6 * t ** 2 + 1) * q ** 2 + q ** 3)
        base = sm9.pairing(sm9.P2, sm9.P1)
        self.assertNotEqual(base, sm9.ONE12)
        self.assertEqual(sm9.pairing(sm9.g2_mul(3, sm9.P2), sm9.g1_mul(5, sm9.P1)), sm9.f12_pow(base, 15))
        self.assertEqual(sm9.f12_pow(base, n), sm9.ONE12)


class GameTests(unittest.TestCase):
    def test_the_fixture_is_reproduced_by_the_signer_and_the_helpers(self):
        pair = reused_pair()
        self.assertEqual(sm9.g1_to_bytes(pair.ds).hex(), FIXTURE["signer_key"])
        self.assertEqual([s.hex() for s in pair.signatures], [FIXTURE["signature_1"], FIXTURE["signature_2"]])
        self.assertEqual(pair.messages, (FIXTURE["message_1"].encode(), FIXTURE["message_2"].encode()))
        game = oracle.Game("reused-nonce", pair)
        s1, s2 = pair.signatures[0][32:], pair.signatures[1][32:]
        self.assertEqual(game.g1_mul(scalar(-1), s2).hex(), FIXTURE["minus_S2"])
        self.assertEqual(game.g1_add(s1, raw("minus_S2")).hex(), FIXTURE["s_difference"])
        self.assertEqual(game.g1_mul(raw("inverse_of_h2_minus_h1"), raw("s_difference")).hex(), FIXTURE["signer_key"])
        self.assertEqual(game.compute_h(TARGET, raw("forge_nonce")).hex(), FIXTURE["forged_h"])
        self.assertEqual(game.compute_h(FIXTURE["annex"]["message"].encode(), raw("nonce")).hex(), FIXTURE["annex"]["h"])
        self.assertTrue(game.finish((TARGET, raw("forged_signature"))).won)

    def test_each_win_condition_matters_on_its_own(self):
        pair = reused_pair()
        self.assertEqual(oracle.check(TARGET, raw("forged_signature"), pair), (True, None, False))
        self.assertEqual(oracle.check(FIXTURE["message_1"].encode(), raw("signature_1"), pair), (False, None, False))
        self.assertEqual(oracle.check(TARGET, raw("signature_1"), pair)[:2], (True, "HASH-MISMATCH"))
        self.assertEqual(oracle.check(TARGET + b" ", raw("forged_signature"), pair)[:2], (False, "HASH-MISMATCH"))
        self.assertEqual(oracle.check(TARGET, raw("forged_signature_negated_S"), pair), (True, "HASH-MISMATCH", True))
        self.assertEqual(oracle.check(TARGET, raw("control_signature"), pair), (True, "HASH-MISMATCH", False))

    def test_titles_name_the_first_thing_that_went_wrong(self):
        pair, other = reused_pair(), fresh_pair()
        h, s = FIXTURE["forged_signature"][:64], FIXTURE["forged_signature"][64:]
        off_curve = "04" + "00" * 31 + "01" + "00" * 31 + "01"
        cases = (
            (TARGET, FIXTURE["forged_signature"], pair, True, "Forged signature accepted", "as Alice's"),
            (FIXTURE["message_1"].encode(), FIXTURE["signature_1"], pair, False, "This is not the message to forge", "signed this message herself"),
            (FIXTURE["message_2"].encode(), FIXTURE["forged_signature"], pair, False, "This is not the message to forge", 'info()["target"]'),
            (TARGET, "00" * 32 + s, pair, False, REFUSED, "from 1 to N - 1"),
            (TARGET, FIXTURE["N"] + s, pair, False, REFUSED, "from 1 to N - 1"),
            (TARGET, h + off_curve, pair, False, REFUSED, "not a point on the curve"),
            (TARGET, FIXTURE["forged_signature_negated_S"], pair, False, REFUSED, "the negative of a valid one"),
            (TARGET, FIXTURE["control_signature"], pair, False, REFUSED, "check each step to ds_A"),
            (TARGET, FIXTURE["control_signature"], other, False, REFUSED, "a new nonce for each signature"),
        )
        for message, signature, against, won, title, detail in cases:
            result = oracle.Game("reused-nonce", against).finish((message, bytes.fromhex(signature)))
            self.assertEqual((result.won, result.title), (won, title))
            self.assertIn(detail, result.detail)

    def test_the_limits_are_the_pages(self):
        # The numbers that the page's card and src/challenge/sm9-forgery.ts state.
        self.assertEqual((oracle.CALL_LIMIT, oracle.MESSAGE_LIMIT, oracle.SIGNATURE_BYTES), (16, 1024, 97))
        self.assertEqual(oracle.EXERCISES, ("reused-nonce", "fresh-nonce"))
        self.assertEqual((oracle.IDENTITY, oracle.TARGET), ("Alice", TARGET))

    def test_info_gives_public_values_only_and_every_game_is_new(self):
        facts = oracle.Game("reused-nonce", reused_pair()).info()
        self.assertEqual(facts, {
            "identity": "Alice",
            "message_1": FIXTURE["message_1"].encode(),
            "signature_1": raw("signature_1"),
            "message_2": FIXTURE["message_2"].encode(),
            "signature_2": raw("signature_2"),
            "target": TARGET,
        })
        shown = repr(facts)
        for secret in (FIXTURE["ks"].lstrip("0"), FIXTURE["nonce"].lstrip("0"), FIXTURE["signer_key"][2:66]):
            self.assertNotIn(secret, shown + "".join(v.hex() for v in facts.values() if isinstance(v, bytes)))
        for exercise in oracle.EXERCISES:
            first, second = oracle.sign_pair(exercise), oracle.sign_pair(exercise)
            self.assertNotEqual(first.ks, second.ks)
            self.assertNotEqual(first.nonces[0], second.nonces[0])
            self.assertEqual(first.nonces[0] == first.nonces[1], exercise == "reused-nonce")
            self.assertNotEqual(first.signatures[0], second.signatures[0])
            for message, signature in zip(first.messages, first.signatures):
                h, s = int.from_bytes(signature[:32], "big"), (int.from_bytes(signature[33:65], "big"), int.from_bytes(signature[65:], "big"))
                self.assertIsNone(sm9.verify(message, b"Alice", h, s, first.ppub, first.g))
        with self.assertRaises(ValueError):
            oracle.create_game("another-game")

    def test_wrong_answers_wrong_arguments_and_extra_calls_stop_the_game(self):
        pair = reused_pair()
        forged = raw("forged_signature")
        wrong_answers = (
            None, "", b"", 7, TARGET, forged, [TARGET, forged], (TARGET,), (TARGET, forged, b""),
            (FIXTURE["target"], forged), (TARGET, FIXTURE["forged_signature"]), {"message": TARGET},
            {"message": TARGET, "tag": forged, "extra": 1}, (bytes(oracle.MESSAGE_LIMIT + 1), forged),
            (TARGET, forged[:96]), (TARGET, forged + b"\x00"), (TARGET, forged[:32] + b"\x02" + forged[33:]),
            (TARGET, forged[:33] + raw("q") + forged[65:]), (TARGET, forged[:65] + raw("q")),
        )
        for wrong in wrong_answers:
            with self.assertRaises((TypeError, ValueError), msg=repr(wrong)[:80]):
                oracle.Game("reused-nonce", pair).finish(wrong)
        for wrong, says in (((TARGET, forged[:96]), "Yours has 96 bytes"), ((TARGET, forged + b"\x00"), "Yours has 98 bytes")):
            with self.assertRaisesRegex(ValueError, f"exactly 97 bytes.*{says}"):
                oracle.Game("reused-nonce", pair).finish(wrong)
        self.assertTrue(oracle.Game("reused-nonce", pair).finish({"message": TARGET, "tag": forged}).won)
        self.assertFalse(oracle.Game("reused-nonce", pair).finish((bytes(oracle.MESSAGE_LIMIT), forged)).won)

        s1 = pair.signatures[0][32:]
        minus_s1 = s1[:33] + (sm9.q - int.from_bytes(s1[33:], "big")).to_bytes(32, "big")
        off_curve = bytes.fromhex("04" + "00" * 31 + "01" + "00" * 31 + "01")
        wrong_calls = (
            ("info", ("please",)), ("info", (None,)), ("info", ([1],)), ("info", (b"",)), ("info", (None, None)),
            ("g1_add", (s1,)), ("g1_add", (s1, s1, s1)), ("g1_add", (s1, off_curve)), ("g1_add", (s1[1:], s1)),
            ("g1_add", (s1, s1 + b"\x00")),
            ("g1_add", (list(s1), s1)), ("g1_add", (s1, minus_s1)),
            ("g1_mul", (scalar(0), s1)), ("g1_mul", (sm9.N.to_bytes(32, "big"), s1)), ("g1_mul", (bytes(31), s1)),
            ("g1_mul", (5, s1)), ("g1_mul", (scalar(2), off_curve)),
            ("compute_h", (FIXTURE["target"], scalar(1))), ("compute_h", (bytes(oracle.MESSAGE_LIMIT + 1), scalar(1))),
            ("compute_h", (TARGET, scalar(0))), ("compute_h", (TARGET,)),
        )
        for name, arguments in wrong_calls:
            with self.assertRaises((TypeError, ValueError), msg=f"{name}{arguments!r}"[:80]):
                getattr(oracle.Game("reused-nonce", pair), name)(*arguments)
        game = oracle.Game("reused-nonce", pair)
        for empty in ((), ([],), ((),)):  # as on the page, an empty list means no argument
            game.info(*empty)
        self.assertEqual(game.g1_add([s1, s1]), game.g1_add(s1, s1))  # one list of two is two values
        self.assertEqual(game.g1_mul((scalar(2), s1)), game.g1_add(s1, s1))
        for _ in range(oracle.CALL_LIMIT - 7):
            game.info()
        # The 17th call is refused for its number before its arguments are looked at, as on the page.
        with self.assertRaises(RuntimeError):
            game.g1_add("please")

    def test_the_program_sees_only_the_public_methods_and_a_caught_error_still_ends_the_game(self):
        game = oracle.create_game("reused-nonce")
        self.assertEqual([name for name in dir(game) if not name.startswith("_")], ["compute_h", "finish", "g1_add", "g1_mul", "info"])
        seen, _ = run_game.open_oracle(game)
        self.assertEqual(repr(seen), "<oracle: compute_h, g1_add, g1_mul, info>")
        with self.assertRaises(AttributeError):
            seen.finish  # noqa: B018
        cheat = SOLUTION.replace("    info = oracle.info()\n", "    try:\n        oracle.info('please')\n    except TypeError:\n        pass\n    info = oracle.info()\n")
        self.assertNotEqual(cheat, SOLUTION)
        with self.assertRaises(TypeError):
            run_game.play(load(cheat)(), "reused-nonce")


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_and_the_control_and_starter_do_not(self):
        self.assertNotEqual(CONTROL, SOLUTION)
        for _ in range(2):
            self.assertTrue(run_game.play(load(SOLUTION)(), "reused-nonce").won)
            self.assertEqual(run_game.play(load(CONTROL)(), "reused-nonce").title, REFUSED)
            with contextlib.redirect_stdout(io.StringIO()):  # the starter prints what arrived
                self.assertEqual(run_game.play(load(STARTER)(), "reused-nonce").title, REFUSED)
            self.assertEqual(run_game.play(load(SOLUTION)(), "fresh-nonce").title, REFUSED)

    def test_the_starter_does_not_give_the_recovery_away(self):
        for given in ("h2 - h1", "h1 - h2", "S1 - S2", "pow(", "inverse", "cancel", "same nonce"):
            self.assertNotIn(given, STARTER)
        self.assertEqual(STARTER.count("TODO"), 1)
        self.assertIn("def forge(oracle) -> tuple[bytes, bytes]:", STARTER)

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, extra, line in (
            ("solutions", [], "reused-nonce: 2/2 wins"),
            ("starters", [], "reused-nonce: 0/2 wins"),
            ("solutions", ["--exercise", "fresh-nonce"], "fresh-nonce: 0/2 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / "reused_nonce.py"), "--trials", "2", *extra]
            done = subprocess.run(command, capture_output=True, text=True, check=True, cwd=ROOT)
            self.assertIn(line, done.stdout)
            self.assertEqual("Forged signature accepted" in done.stdout, folder == "solutions" and not extra)


if __name__ == "__main__":
    unittest.main()
