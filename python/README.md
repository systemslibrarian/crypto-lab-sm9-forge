# SM9 Forge Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-sm9-forge/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/reused_nonce.py` and read it. It already reads the two signatures into numbers and
   points for you, and it prints what arrived.
2. Run it. It returns a real signature by Alice, but on another message, so it wins no games yet.

   ```sh
   python3 run_game.py starters/reused_nonce.py
   ```

3. Change the program until it wins. Then run the same program against the second signer:

   ```sh
   python3 run_game.py starters/reused_nonce.py --exercise fresh-nonce
   ```

On Windows, type `py` instead of `python3`.

## How Alice signs

Alice's signing key `ds_A` is a point of the group G1. An authority made it from her name and keeps
the master key. To sign a message `M`, her software:

1. picks a secret nonce `r`, a number from 1 to N − 1;
2. computes `h = H2(M ‖ g^r)`, a number from 1 to N − 1. Here `g` is a fixed value that comes
   from this game's master public key, and `‖` means "followed by";
3. computes the point `S = [r − h]ds_A`, that is `ds_A` added to itself `(r − h) mod N` times.

The signature is the pair `(h, S)`. The verifier checks it with Alice's name and the master public key.
It never needs `r` or `ds_A`.

## The two exercises

| Exercise | The signer | Your program receives | It must return |
| --- | --- | --- | --- |
| `reused-nonce` | deliberately broken: one nonce `r` for both messages | two messages, their two signatures and a third message | the third message and a signature on it |
| `fresh-nonce` | the lab's normal signer: a new random nonce for every signature | the same | the same |

The file `reused_nonce.py` belongs to the first exercise. Use `--exercise fresh-nonce` to run it
against the second one. In the second exercise, no program should be able to recover the key from
these two signatures. Explain why yours loses there.

Every game makes a new master key, a new signing key for Alice and new nonces. You win a game when
your message is exactly the message to forge, `oracle.info()["target"]`, and the verifier accepts
your signature for Alice under that game's master key. An error, a broken rule or a wrong return
type stops the game. It is never counted as a win.

## What your program receives

`def forge(oracle) -> tuple[bytes, bytes]:` must end with `return message, signature`.

- `oracle.info()` returns a dictionary: `"identity"` (`"Alice"`), `"message_1"`, `"signature_1"`,
  `"message_2"`, `"signature_2"` and `"target"`, the message to forge. Messages are bytes.
- A signature is 97 bytes: the number `h` as 32 bytes, most significant byte first, then the point
  `S` as 65 bytes.
- A point is 65 bytes: the byte `04`, then `x` and then `y`, 32 bytes each.
- A number is 32 bytes, most significant byte first: `k.to_bytes(32, "big")`.
- N, the order of G1, is
  `0xB640000002A3A6F1D603AB4FF58EC74449F2934B18EA8BEEE56EE19CD69ECF25`.
  Every number in a signature is a number mod N.

Three free helpers do the curve and pairing work:

- `oracle.g1_add(P, Q)` returns the point `P + Q`. If the sum is the point at infinity (when `Q` is
  `−P`), the game stops, because that point has no `x` and `y`.
- `oracle.g1_mul(k, P)` returns the point `[k]P`. `k` is 32 bytes for a number from 1 to N − 1.
  `[N − 1]P` is the point `−P`.
- `oracle.compute_h(message, r)` returns `h = H2(message ‖ g^r)` as 32 bytes. `message` is bytes,
  at most 1,024 bytes. `r` is 32 bytes for a number from 1 to N − 1.

`info()` and the three helpers are free, but one game allows at most 16 calls in total. A point must
lie on the curve y² = x³ + 5. The returned message may have at most 1,024 bytes.

## Hints

- The starter has `N`, `number()`, which reads 32 bytes as a number, and `scalar()`, which writes a
  number mod N as 32 bytes. `scalar(-1)` is N − 1, so `oracle.g1_mul(scalar(-1), P)` is the point
  `−P`.
- To divide by `x` mod N, multiply by its inverse, `pow(x, -1, N)`. The operators `/` and `//` do
  not divide mod N.
- The key you recover is a point, not a number. That is enough: `S = [r − h]ds_A` needs only the
  point.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: one worked answer. Try it yourself first.
- `oracle.py`: the two signers, the verifier and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: a small and slow SM9 in pure Python (SM3, the curves, the pairing) and helper
  functions. You do not need to read it. It is for this classroom game only.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The signers here are small teaching programs. A real SM9 signer must draw a new secret nonce for
every signature, from a good random source.
