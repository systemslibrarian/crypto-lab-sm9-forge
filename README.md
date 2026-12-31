# SM9 Forge

**GM/T 0044.5-2016 vectors · GM/T 0044-2025 · GB/T 38635 · ISO SM9**

SM9 identity-based key extraction, digital signature, key exchange and public key
encryption, run in the browser against the historical worked examples printed in
GM/T 0044.5-2016.

**Live demo:** https://systemslibrarian.github.io/crypto-lab-sm9-forge/

---

## What It Is

SM9 is China's identity-based cryptography standard: your identity string *is* your
public key, and an authority called the KGC mints the matching private key. This lab
implements the whole family — key extraction, the digital signature algorithm
(GM/T 0044.2), the key exchange protocol (GM/T 0044.3), and the key encapsulation
mechanism and public key encryption (GM/T 0044.4) — over the 256-bit Barreto-Naehrig
curve and R-ate pairing of GM/T 0044.5 clause 3.1.

The thing worth coming for is **how the private key is made**. Boneh-Franklin IBE, the
scheme most people meet first, hashes an identity *to a curve point* and multiplies it
by the master secret. SM9 hashes the identity *to a scalar*, adds the master secret,
and **inverts** — `t1 = H1(ID‖hid, N) + ks`, `t2 = ks · t1⁻¹`, `ds_A = [t2]P1`. No
hash-to-curve appears anywhere in SM9 key extraction. That one structural difference
pays for itself twice over: SM9 carries **two** master key pairs in mirrored pairing
groups, so the authority can both read your mail and sign in your name; and the
inversion makes the identity hash **cancel** out of the verification equation, so a
passing check proves that extraction and verification agreed on a map, not that either
of them used SM9's.

**Security model.** The KGC uses the relevant master secret to derive a user's
long-term private key from their identity and the function identifier. Pane 4 shows
what this permits for signatures and public-key encryption. The separate key
exchange also uses a fresh secret from each participant. The escrow exercise
does not establish whether a passive observer can recover a past session key.

**Challenge.** After the five exhibits, a Python Challenge asks you to write the
reused-nonce attack yourself: recover Alice's signing key from two of her signatures and
sign a message she never signed, then watch the same program fail against a signer that
draws a fresh nonce for every signature.

**Not production cryptography — a teaching demo.** Everything runs in your browser.
Key material is per-session and in memory; nothing is persisted and nothing leaves the
page.

## Exhibits

1. **Parameters, and the SM3 layer** — the BN256 curve constants read from
   GM/T 0044.5 clause 3.1, with `cid = 0x12` and `eid = 0x04` decoded into words, then
   H1, H2 and the KDF reproduced against the standard's own printed sub-values **with
   no pairing running**. A deliberately wrong negative control runs beside them and
   must be reported as a mismatch.
2. **Extraction — the inversion** — the headline. The five lines of the relation are
   painted before anything is computed and fill one operation at a time when you press
   Extract. A two-state control then asks the same five questions under SM9's own H1 and
   under an altered identity map: the key differs, the annex's pinned intermediates stop
   matching and the real verifier refuses — while the cancellation identity still holds
   and a verifier using the same altered map still accepts. Boneh-Franklin's
   multiplication is drawn beside it for contrast, the two master key pairs are shown in
   their mirrored groups, and a control drives the `t1 = 0` branch the standard defines
   and almost nothing ever reaches.
3. **The three protocols** — sign/verify against Annex A, key exchange against
   Annex B, and KEM/encryption against Annexes C and D, each beside its pinned vector
   with a byte-equality badge. Signing with the annex's pinned nonce is
   byte-reproducible; a newly sampled nonce normally changes the signature, which is verified separately.
4. **What the KGC can do** — escrow as two separate powers: with `ke` it derives any
   identity's decryption key and reads the message, and with `ks` it derives any
   identity's signing key and produces a signature this page's own verifier accepts.
5. **The break, and the divergence** — a reused nonce recovers the private key and
   forges with it, and Annex B runs at both `hid` values from one master key, reaching
   two different session keys that are labelled by source rather than ranked.
6. **Challenge** — write the reused-nonce key recovery yourself in Python and measure it
   against fresh games; see [Challenge](#challenge-recover-alices-key-from-a-reused-nonce-then-forge)
   below.

## How the Lab Is Sequenced

The five exhibits are **five gated steps**, not five panels on a page. A step unlocks
when the step before it has produced a real result — not when its button was pressed,
which is a different claim — so the SM3 layer is reproduced before a key is extracted,
and extraction produces a result before the protocol worked examples run. Those
examples use their own published inputs. Completed steps collapse to the one
line they earned, with a control to reopen them, and the exhibit strip at the top
carries anchors (`#step-sm3`, `#step-extract`, `#step-protocols`, `#step-kgc`,
`#step-break`, then `#challenge`) so a presenter can jump to an act without scrolling
through the audit trail.

Nothing is computed that the visitor did not cause. The page used to open with pane 1
saying *pending — not yet run* directly above pane 2 saying *ds_A issued*: the headline
act had already happened and nobody had pressed anything.

**Guided** is the default. **Full evidence** unlocks and expands everything at once and
is one control away at the top — progressive disclosure that cannot be switched off is
just material hidden from the people most likely to check it. Neither view persists:
progress lives in memory and a reload is a full reset, deliberately, because a restored
half-run would be restoring verdicts about inputs the reader can no longer see.

**Copy run transcript** exports the run as JSON — inputs, verdicts, status words,
source labels and computed values — read off the rendered page rather than assembled
beside it, so it cannot disagree with what the page claimed.

### The five-minute path

1. **Run the SM3 checks.** Published vectors reproduced, the negative control reported
   as a mismatch, and zero pairings.
2. **Extract Alice.** Watch `ID‖hid → h1 → t1 → t1⁻¹ → t2 → ds_A` fill one operation at
   a time.
3. **Switch the identity map to an altered H1.** Same five questions; three answers
   change and two do not, and the two that hold are exactly what a round trip can check
   about itself.
4. **Run the KGC's two powers.** It reads a message encrypted to an identity it does
   not hold, and signs as that identity.
5. **Reuse a nonce.** Recover the private key point and forge a third message through
   the real verifier, then meet the `hid` divergence beside it.

## When to Use It

- Use it to see **why an identity-based private key is not a hashed point**, because
  the inversion is visible as its own step and the Boneh-Franklin comparison is drawn
  beside it.
- Use it to understand **what key escrow actually buys an authority**, because both
  powers run live against derived keys rather than being asserted in prose.
- Use it to learn **what a passing signature check does and does not establish**,
  because the page reaches a state where every self-check is green and the identity
  binding is still wrong.
- Do **not** use it for anything real — it is a demo app and does not provide hardened
  operational controls. No constant-time guarantees are claimed or tested, key
  material lives in ordinary JavaScript memory, and the nonce-reuse path exists
  precisely to break the scheme.

## Challenge: Recover Alice's Key from a Reused Nonce, then Forge

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-sm9-forge/#challenge) lets
students write and run Python in the page. It is the natural next step after step 5: there the
page recovers the key for you, here you write the recovery. Level: advanced.

| Exercise | The signer | What the program receives | What it must return |
| --- | --- | --- | --- |
| Reused nonce | deliberately broken: one nonce `r` for both messages | two messages by Alice, their two signatures and a third message | the third message and a 97-byte signature on it |
| Fresh nonces | this lab's normal `sign()`: a new random nonce for each signature | the same | the same |

The program is `def forge(oracle) -> tuple[bytes, bytes]:` and returns `message, signature`. A
signature is `h` as 32 bytes, then `S` as 65 bytes (`04`, `x`, `y`). `oracle.info()` gives the
public values. Three free helpers call the lab's own code for what Python's standard library
cannot do: `g1_add(P, Q)` adds two points of G1, `g1_mul(k, P)` multiplies a point by a number
from 1 to N − 1, and `compute_h(message, r)` returns `h = H2(message ‖ g^r)`, the signing step
that needs the pairing (`g = e(P1, Ppub-s)`). One game allows 16 calls in total, and a message may
have at most 1,024 bytes.

Every game makes a new master signature key, a new signing key `ds_A` for Alice and new nonces,
all with `crypto.getRandomValues`. A game is won only when both of these are true:

1. The returned message is exactly the message to forge.
2. This lab's verifier, `verify()` in `src/sm9/sign.ts` (GM/T 0044.2 clause 7.1), accepts the
   signature for Alice at `hid = 0x01` under that game's master public key.

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval.
The worked solution computes `S1 − S2 = [h2 − h1]ds_A`, multiplies by the inverse of `h2 − h1`
mod N and signs the target with the recovered point: it wins every game of the first exercise.
The starter, which returns Alice's real first signature with the target message, wins none, and
neither does the control, the solution without the division. Against fresh nonces the same
solution wins none, because `S1 − S2` then still carries the two unknown nonces. An exception, a
wrong return type, a broken rule or a timeout stops the run as an error and is never counted as a
win. The result is about the two signers in this lab, not about any real SM9 software.

The rules of the game are in `src/challenge/sm9-forgery.ts`, and the signer, the verifier, the
extraction and the pairing are the ones the exhibits use. Python runs in the browser with Pyodide,
which is served from this site and is loaded only after the first run. The panel itself is drawn
when a reader scrolls near it or follows a Challenge link, so the landing page stays inside the
geometry gate's height budget; the gate measures the drawn panel's text separately.

**The page's security policy changed for the Challenge.** This page's Content Security Policy
(the browser's list of what the page may load and run) was stricter before the Challenge: it ran
only scripts that the page named in advance. Now it also runs WebAssembly, background workers and
scripts that the page makes for itself while it runs, so that your Python can run in this page. A
script written inside the page still runs only if the policy names it. It still blocks
scripts, styles, images and data from every other site, and it still blocks `eval()`, which runs a
piece of text as JavaScript code. In policy terms: `script-src` was `'self'` plus the sha256 hash
of the theme pin. It now also has the sha256 hash of the one inline script in the Python runner's
frame, `'wasm-unsafe-eval'` and `blob:`, and `worker-src 'self' blob:` is new. `connect-src` is
still `'self'`, and every other directive is unchanged. `test/csp.test.js` pins the whole policy,
recomputes both hashes, and fails on any other host, a wildcard, `'unsafe-inline'` or
`'unsafe-eval'`.

**Python kit.** The panel links to `sm9-forge-python-kit.zip`, which plays the same games on your
own computer with a small pure-Python SM9 (checked against the GM/T 0044.5 Annex A signature). It
needs Python 3.10 or newer and nothing else. Its source is in [`python/`](python/), with its own
[README](python/README.md).

## What Can Go Wrong

**A passing check does not pin which identity-to-scalar map produced the key.**
This is the lab's headline finding, and it needs stating precisely because the loose
version of it is false. SM9 verification *does* check the identity binding:
`h1 = H1(ID‖hid, N)` feeds `P = [h1]P2 + Ppub-s`, and a key for another identity, a
key extracted at a different `hid`, or a key extracted under a non-standard H1 are all
refused at `HASH-MISMATCH`.

What the equation does not pin is *which* map both sides used. Extraction sets
`t1 = H1 + ks` and `t2 = ks · t1⁻¹`, so `t1 · t2 = ks` for any H1 whatsoever, and
verification computes `u = e(S, P) = e(P1, P2)^(l·ks)` — **H1 cancels, provided both
sides use the same one.** So a KGC and a verifier that agree on a non-standard
identity hash interoperate perfectly, and their green check says nothing about
conformance to SM9. Pane 3 runs exactly that: the same identity and the same `hid`,
with one extra domain byte in front of H1 on *both* sides, and the page's own
unmodified verifier accepts — while the row beneath shows SM9's real verifier refusing
the same key.

**Conformance is not self-certifying, and the fleet has a real instance of it.** The
same structure runs through key exchange, where `g1`, `g2` and `g3` are
`hid`-independent because `t3` cancels inside `e(R_A, de_B)`, so `hid` reaches the
session key only through the KDF input. That is not a hypothetical: GmSSL and the
standard's own Annex B disagree about `hid` for key exchange, each is internally
consistent, and each produces passing checks against itself. Pane 5 runs both.

**The KEM has no integrity check, and public key encryption does.** GM/T 0044.4
clause 6.2.1 is: check `C` is in G1, pair, KDF, output — with an error only if `K' = 0`.
Decapsulating with a different user key therefore yields a *different key silently*,
not a failure. Encryption fails closed at the MAC, clause 7.2.1 step B4. The page shows
the two outcomes side by side because the difference is the lesson.

**One reused nonce is fatal, and what it costs is a point.** Two signatures over
different messages under one `r` give `S1 − S2 = [h2 − h1]ds_A`, so
`ds_A = [(h2 − h1)⁻¹](S1 − S2)`. The `r` cancels — an attacker never needs it. What
comes back is the private key **point** in G1 and no scalar at all, because an SM9
private key *is* a group element. [SM2 Forge](https://systemslibrarian.github.io/crypto-lab-sm2-forge/)
makes the same mistake and recovers a scalar `d`; the difference is not the attack, it
is what a private key is.

**`hid = 0x02` and `hid = 0x03` do not interoperate.** GM/T 0044.5 Annex B declares
`0x03` and reaches `SK = 68b20d30…`; GmSSL, `emmansun/gmsm` and Bouncy
Castle use `0x02` for key exchange and reach `SK = c5c13a8f…`. Both are internally
consistent. The normative text pins no value at all — clause 5.3 says only that the
KGC "selects a one-byte identifier hid and makes it public".

**Two lines of the pinned Annex B example disagree with its computed values.**
Inside an otherwise-`0x03` example, two lines print the `hid` byte as `02`. The
inconsistency has three checks: the H1 digest printed beside each is byte-identical to
the `0x03` digest printed in key extraction; `H1("Bob"‖0x02)` appears nowhere in the
document; and taking the bytes literally makes the two sides **disagree**, while the
annex itself prints `SK_A == SK_B`. Transcribing those lines literally will not
reproduce `R_A`. **This does not establish why GmSSL chose `0x02`** — that is an
inference nobody has confirmed, and GmSSL documents no reason. The two editions have
not been compared here, so the computations do not establish whether this discrepancy
originated in the Chinese source or its translation.

## Real-World Usage

The vectors in this lab are historical **GM/T 0044.5-2016 Annex A–D** examples. State
Cryptography Administration [Announcement 54](https://oscca.gov.cn/sca/xwdt/2026-01/05/content_1061311.shtml)
replaced all five GM/T 0044-2016 industry-standard parts with **GM/T 0044.1–.5-2025**
effective July 1, 2026 and withdrew the 2016 editions on that date. Separately, the
national **GB/T 38635.1-2020** and **GB/T 38635.2-2020** series remains current; the
[official Part 2 registry](https://std.samr.gov.cn/gb/search/gbDetailed?id=mNb7sUw2K28%3D&mode=p)
also records an active revision project. Internationally, the signature is
**ISO/IEC 14888-3:2018 clause 7.4, under the name "Chinese IBS"**, and the key
encapsulation is **ISO/IEC 18033-5:2015/Amd 1:2021, "Amendment 1: SM9 mechanism"**,
clause 9.4.

## How to Run Locally

```
npm ci
npm run dev
```

`npm test` runs the Python kit's tests, the unit suite, the known-answer tests and the
CSP guard (`test/csp.test.js`, which pins the page's Content-Security-Policy directive by
directive). `npm run test:oracle` runs the independent cross-check. `npm run test:e2e`
runs the claims suite and the Challenge's browser tests, `npm run test:a11y` the
accessibility gate and `npm run test:geometry` the visual-quality gate; all three need
`npx playwright install chromium` first. `npm run test:challenge-mutations` applies 57
deliberate mistakes to the Challenge's game, one at a time, and requires a test to fail
for each.

The browser gates build first and serve the production build on **port 4711**, which is
this lab's own rather than Vite's default 4173. That is not a preference: several labs
in this fleet kept the default, and `reuseExistingServer` then hands the suites whatever
is already answering on it — a cold run here was silently judged against
`crypto-lab-glass-box` until the port was changed. All three places that name it
(`use.baseURL`, `webServer.command`, `webServer.url`) live in `playwright.config.ts`.

## Build & Verify

The production type-check uses the native TypeScript 7 compiler. The SM3 and
SM4 packages currently declare TypeScript 5 JavaScript-API peers, so that API
stays installed side-by-side; `npm run check:typescript` guards both identities
and strict native-compiler rejection controls without bypassing peer validation.

**427 unit tests (8 of them for the Challenge's game), 41 rendered-verdict claims tests,
14 Challenge browser tests, 20 Python kit tests, a 7-test CSP guard, a 26-test independent
cross-check and an 8-test geometry gate.** `npm run test:challenge-mutations` adds 57
deliberate mistakes in the Challenge's game, each of which a named test must catch. The
accessibility gate scans the production build at 1280px and 380px across 22 driven states
each — the guided path a visitor actually walks, including the locked, collapsed and
Full-evidence renderings, a finished Challenge batch and a Challenge run stopped by an
error — and blocks the
deploy on any WCAG 2.1 A/AA violation.

**The geometry gate is the one axe cannot run.** It measures the landing page's height,
where the first meaningful action sits in the viewport, the hero's stacked gap at phone
width, and the painted size of every text run. It exists because the two pane-2 SVG
diagrams passed the accessibility gate while rendering their labels at roughly five CSS
pixels on a phone: the contrast oracle measured them correctly, and contrast is not
legibility. Both diagrams are HTML now, and the rule that caught them is a test.

**Known-answer tests.** Every published figure comes from historical GM/T 0044.5-2016, fetched directly from
gmbz.org.cn (`md5 40cee7ca9ab2b885dee2158b2d4a12cc`) and pinned in
`src/sm9/fixtures/`. Annex A signature 47/47 including all eight must-reject cases,
Annex B key exchange 37/37, Annex C KEM 25/25, Annex D encryption 53/53 across both
modes, failure direction 15/15. The BN256 constants are not merely transcribed: their
test re-derives `q`, `N` and the trace from `t` using the standard's own polynomials.

**The independent cross-check shares no code path with the runtime** — GmSSL C's own
pinned vectors from `tests/sm9test.c`, plus OpenSSL's SM3 through `node:crypto` driving
the same H1/H2/KDF constructions. It is not decorative: writing it caught a mis-derived
assertion, where `hex_fn_nsub` turned out to be the reverse subtraction `y − x` rather
than `N − x`.

**A multi-block H1 case had to be generated.** Every H1 input in the entire standard is
an identity plus one `hid` byte — 4 to 6 bytes — so H1 never crosses a 64-byte SM3
block anywhere in the annexes. H2 and the KDF are already multi-block there (404, 451
and 1288 bytes). The generated cases run at 49, 50, 60, 62, 119 and 200 bytes and are
cross-checked three ways.

**The pairing engine is vendored, and was verified before use.**
`src/vendor/gmssl-sm9.js` is GmSSL-JS's `js/sm9.js`, Apache-2.0, with its notice
preserved. The single change is at the end of the file: the bare `pairing_test()` call
was removed and the function exported instead, because upstream's self-check only
`console.log`s a boolean and exits 0 whether it passes or fails. It was driven through
65 of GmSSL C's own `hex_*` vectors plus 24 consistency checks covering the branches
that have no C vector.

### Limits of that verification, stated rather than implied

- **The Fp12 pairing values rest on one engine.** Three implementations agree on every
  non-pairing value, but `g`, `w`, `u` and `w'` are the *standard's printed values
  agreeing with GmSSL-JS*, not two independent pairing engines agreeing. No second
  browser-capable SM9 pairing implementation exists to close this.
- **No constant-time claim is made or tested.** This is ordinary JavaScript with BigInt
  arithmetic; it is not hardened against timing analysis and nothing here measures that.
- **`GB/T 41389-2022` has not been read** by anyone who worked on this lab. It is
  reportedly where the `hid = 1` / `hid = 3` convention is actually pinned, which makes
  it the most load-bearing document for the `hid` question, and it is cited here as
  unread rather than summarised second-hand.
- **ISO/IEC 14888-3:2018's clause 7.4 body is paywalled.** The mechanism is named
  "Chinese IBS" in the publicly readable front matter, which never uses the string
  "SM9"; that the body matches GM/T 0044.2 step for step is not verified here.
- **The `hid = 0x02` attributions were read, not inherited.** GmSSL, `emmansun/gmsm`
  and Bouncy Castle were each checked in source. Bouncy Castle declares
  `HID_EXCHANGE = (byte)0x02` in
  `core/src/main/java/org/bouncycastle/crypto/params/SM9EncMasterPrivateKeyParameters.java`,
  and its own comment there attributes the value to the Chinese edition of the
  GM/T 0044.5-2016 Annex B worked example, noting the official English edition of the
  same annex chose `0x03`. **That last attribution is Bouncy Castle's claim about the
  two editions, quoted rather than confirmed here** — this lab has not compared the two
  editions itself, and says so on the page.

### A note on npm packages claiming SM9

**`@lryncloud/crypto` is not SM9, and should not be used.** Its G1 and G2 elements are
bare scalars, its "pairing" multiplies two scalars mod `n`, GT is a single integer, and
its signature is `s = d·h mod n` — while it pins the genuine SM9 `q`, `n`, `P1` and
`hid` bytes so the parameter file looks authentic. It hashes domain-separation strings
such as `"SM9-H1-SIGN"` in place of H1's `0x01`-prefixed two-block counter chain. At the
time of writing no vetted browser-capable SM9 package exists on npm: `@li0ard/sm9` does
not exist, and `gmssl-node` is a native addon that cannot run in a browser and exposes
no way to load a pinned master key.

## Performance

One R-ate pairing measures **median 12.92 ms, p95 17.64 ms** in Node on an Apple M5
(n = 50, warmed). In the browser it is roughly **4-5 ms in Chromium and 18-22 ms in
Firefox**. Verification costs two pairings and is comfortable everywhere; key exchange
costs several. These are measurements of one machine and one build, not a benchmark of
SM9.

## Security level

The cited post-exTNFS figures have different scopes and are **not** a concrete SM9
range. Menezes, Sarkar and Singh give a family-level 110-bit conservative estimate for
BN curves with a 256-bit prime ([ePrint 2016/1102](https://eprint.iacr.org/2016/1102),
Remark 6). Barbulescu and Duquesne calculate 99.69 bits for the different BN parameter
`u = −2^62 − 2^55 − 1` ([ePrint 2017/334](https://eprint.iacr.org/2017/334), section
5.2), not SM9's `t = 0x600000000058f98a`. The figures explain why a generic pre-exTNFS
128-bit label needs reevaluation; assigning SM9 a concrete level requires a source that
evaluates SM9's actual parameter.

**BN254 is a different curve.** On 6 December 2026 the Ethereum Foundation said BN254
(Ethereum's alt_bn128) should be treated as insecure
([Ethereum Foundation, BN254 security warning](https://blog.ethereum.org/2026/12/06/bn254-security-warning)).
SM9's BN256 curve is not BN254: it has a different seed and `b = 5` rather than 3, and
the warning does not name it. That is not a statement that SM9's curve is unaffected.

## Curve status · Dec 2026

Reviewed **31 December 2026**. **OFFICIAL ACTION:** on 30 December 2026, ODNI, ONCD, NSA, CISA and NIST put **pairing-based cryptography** in the group to mitigate immediately, as part of the move to post-quantum cryptography. SM9 is built on pairings, so that group includes it. The statement does not name SM9 or its BN256 curve, and it publishes no attack, cost, or security level. It is U.S. guidance; SM9 is a Chinese national standard, and the statement does not change that standard. [Joint statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography) · [dated notice and sources](https://github.com/systemslibrarian/crypto-lab/blob/main/docs/curve-status-2026-12.md)

## License

MIT — see [LICENSE](LICENSE).

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **SM9 general.** State Administration for Market Regulation; Standardization Administration of China. Information security technology—Identity-based cryptographic algorithm SM9—Part 1: General. GB/T 38635.1-2020, 2020. [Official publication](https://openstd.samr.gov.cn/bzgk/std/std_list_type?p.p2=38635). The published 2020 national-standard edition, distinguished from the separately discussed GM/T editions.
- **SM9 algorithms.** State Administration for Market Regulation; Standardization Administration of China. Information security technology—Identity-based cryptographic algorithm SM9—Part 2: Algorithms. GB/T 38635.2-2020, 2020. [Official registry entry](https://std.samr.gov.cn/gb/search/gbDetailed?id=mNb7sUw2K28%3D&mode=p). The published 2020 national-standard edition, distinguished from the separately discussed GM/T editions.
- **Boneh-Franklin identity-based encryption.** Dan Boneh, Matt Franklin. Identity-Based Encryption from the Weil Pairing. Advances in Cryptology — CRYPTO 2001, LNCS 2139, Springer, pp. 213–229, 2001. [doi:10.1007/3-540-44647-8_13](https://doi.org/10.1007/3-540-44647-8_13). Proposes a fully functional identity-based encryption scheme built on a bilinear map such as the Weil pairing, with chosen-ciphertext security in the random oracle model; it is the scheme Exhibit 2 draws beside SM9, where Boneh-Franklin hashes an identity to a curve point and multiplies while SM9 hashes it to a number and inverts.
- **Sakai-Kasahara key construction.** Liqun Chen, Zhaohui Cheng, John Malone-Lee, Nigel P. Smart. Efficient ID-KEM based on the Sakai–Kasahara key construction. IEE Proceedings - Information Security 153(1), pp. 19–26, 2006. [doi:10.1049/ip-ifs:20055070](https://doi.org/10.1049/ip-ifs:20055070). Describes an identity-based key encapsulation mechanism on the Sakai–Kasahara key construction and how to build identity-based encryption from it; SM9's key extraction in Exhibit 2, which inverts the identity hash plus the master secret, and its KEM in Exhibit 3 follow this key construction.
- **Weak signing randomness in practice.** Ziyu Wang, Hui Yu, Zongyang Zhang, Jiaming Piao, Jianwei Liu. ECDSA weak randomness in Bitcoin. Future Generation Computer Systems 102, pp. 507–513, 2020. [doi:10.1016/j.future.2019.08.034](https://doi.org/10.1016/j.future.2019.08.034). Studies weak randomness in the ECDSA signatures of Bitcoin and the private-key leakage it causes; Exhibit 5 and the Challenge show the most extreme case in SM9, one nonce used for two signatures, which gives away the private key point.
- **Side-channel and fault attacks on SM9.** Qi Zhang, An Wang, Yongchuan Niu, Ning Shang, Rixin Xu, Guoshuang Zhang, Liehuang Zhu. Side-Channel Attacks and Countermeasures for Identity-Based Cryptographic Algorithm SM9. Security and Communication Networks 2018, article 9701756, 2018. [doi:10.1155/2018/9701756](https://doi.org/10.1155/2018/9701756). Attacks SM9 implementations with simple power analysis, template attacks and fault attacks, revealing the secret key from one execution on an 8-bit microcontroller (template attack) or from two runs with different results (fault attack), and gives countermeasures; this lab's JavaScript makes no constant-time claim and measures none of these leaks.
- **NFS advances and pairing security.** Alfred Menezes, Palash Sarkar, Shashank Singh. Challenges with Assessing the Impact of NFS Advances on the Security of Pairing-Based Cryptography. Paradigms in Cryptology – Mycrypt 2016, LNCS 10311, Springer, pp. 83–108, 2017. [doi:10.1007/978-3-319-61273-7_5](https://doi.org/10.1007/978-3-319-61273-7_5). Examines how advances in the number field sieve for discrete logarithms affect the security of pairing-based cryptography; the security note on this page quotes its family-level 110-bit estimate for BN curves with a 256-bit prime, which is not a concrete figure for SM9's own parameter.
- **Updated pairing key sizes.** Razvan Barbulescu, Sylvain Duquesne. Updating Key Size Estimations for Pairings. Journal of Cryptology 32(4), pp. 1298–1336, 2019. [doi:10.1007/s00145-018-9280-5](https://doi.org/10.1007/s00145-018-9280-5). Revises the key sizes that pairing-friendly curves need after number field sieve progress on discrete logarithms; the security note on this page quotes its 99.69-bit calculation for the BN parameter u = −2^62 − 2^55 − 1, a different curve from SM9's BN256.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [SM2 Forge](https://systemslibrarian.github.io/crypto-lab-sm2-forge/)
- [IBE Gate](https://systemslibrarian.github.io/crypto-lab-ibe-gate/)
- [Pairing Gate](https://systemslibrarian.github.io/crypto-lab-pairing-gate/)

<!-- END GENERATED RELATED DEMOS -->

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
