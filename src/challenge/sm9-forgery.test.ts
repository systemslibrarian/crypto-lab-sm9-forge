import { readFileSync } from 'node:fs';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import annexA from '../sm9/fixtures/annexA-fixture.json';
import { bytesToHex, hexToBytes } from '../sm9/hash';
import { N, Q } from '../sm9/params';
import { verify } from '../sm9/sign';
import {
  CALL_LIMIT,
  IDENTITY,
  MESSAGE_LIMIT,
  MESSAGES,
  POINT_BYTES,
  SCALAR_BYTES,
  SIGNATURE_BYTES,
  TARGET,
  createSm9ForgeryChallenge,
  evaluateForgery,
  explainForgery,
  sameNonce,
  scalarBytes,
  signPair,
  type ForgeryAnswer,
  type SignedPair,
  type Signer,
} from './sm9-forgery';

/**
 * Values made from the published GM/T 0044.5 Annex A key, nonce and w with OpenSSL's SM3 and a
 * separate point-arithmetic script. See "source" and "computed_with" in the file.
 */
const fixture = JSON.parse(
  readFileSync(new URL('../../python/fixtures/sm9-forgery.json', import.meta.url), 'utf8'),
) as Record<
  'N' | 'q' | 'ks' | 'identity' | 'signer_key' | 'nonce' | 'message_1' | 'message_2' | 'target'
  | 'signature_1' | 'signature_2' | 'minus_S2' | 's_difference' | 'inverse_of_h2_minus_h1'
  | 'forge_nonce' | 'forged_h' | 'forged_signature' | 'forged_signature_negated_S' | 'control_signature',
  string
> & { hid: number; annex: { message: string; h: string; S: string; signature: string } };

const encode = (text: string): Uint8Array => new TextEncoder().encode(text);
const bytes = (hex: string): Uint8Array => hexToBytes(hex);
const num = (data: Uint8Array): bigint => BigInt(`0x${bytesToHex(data)}`);
const SLOW = { timeout: 120_000 };

/** The published Annex A master key and nonce, used for both signatures. */
const fixturePair = (signer: Signer = 'reused-nonce'): SignedPair =>
  signPair(signer, { ks: BigInt(`0x${fixture.ks}`), nonce: BigInt(`0x${fixture.nonce}`) });

const FIXTURE_PAIR = fixturePair();

type Info = Record<'message_1' | 'signature_1' | 'message_2' | 'signature_2' | 'target', Uint8Array> & { identity: string };
type Call = (game: StudentGame<ForgeryAnswer>, ...values: unknown[]) => Promise<Uint8Array>;
const info = async (game: StudentGame<ForgeryAnswer>): Promise<Info> => await game.oracles.info([]) as unknown as Info;
const call = (name: string): Call => async (game, ...values) => await game.oracles[name]!(values) as Uint8Array;
const add = call('g1_add');
const mul = call('g1_mul');
const computeH = call('compute_h');

/**
 * The worked Python solution, step by step through the oracle, returning what the page's runner
 * makes of a (message, signature) pair. With `divide` false it is the control: it uses S1 − S2
 * itself as the key.
 */
async function solve(game: StudentGame<ForgeryAnswer>, divide = true, nonce = 0x1234567n): Promise<{ message: Uint8Array; tag: Uint8Array }> {
  const given = await info(game);
  const [h1, h2] = [num(given.signature_1.subarray(0, 32)), num(given.signature_2.subarray(0, 32))];
  const [S1, S2] = [given.signature_1.subarray(32), given.signature_2.subarray(32)];
  const difference = await add(game, S1, await mul(game, scalarBytes(N - 1n), S2));
  const key = divide ? await mul(game, scalarBytes(modInverse(h2 - h1)), difference) : difference;
  const h = num(await computeH(game, given.target, scalarBytes(nonce)));
  const S = await mul(game, scalarBytes((((nonce - h) % N) + N) % N), key);
  return { message: given.target, tag: new Uint8Array([...scalarBytes(h), ...S]) };
}

function modInverse(value: bigint): bigint {
  let [a, b, x, y] = [((value % N) + N) % N, N, 1n, 0n];
  while (b !== 0n) {
    const quotient = a / b;
    [a, b, x, y] = [b, a - quotient * b, y, x - quotient * y];
  }
  return ((x % N) + N) % N;
}

const answer = (message: string, signatureHex: string): ForgeryAnswer => ({ message: encode(message), signature: bytes(signatureHex) });

describe('SM9 forgery Challenge', () => {
  it('pins the call limit, the sizes, the three messages and what info() discloses', async () => {
    expect(CALL_LIMIT).toBe(16);
    expect(MESSAGE_LIMIT).toBe(1024);
    expect([SIGNATURE_BYTES, POINT_BYTES, SCALAR_BYTES]).toEqual([97, 65, 32]);
    expect(IDENTITY).toBe(fixture.identity);
    expect(MESSAGES).toEqual([fixture.message_1, fixture.message_2]);
    expect(TARGET).toBe(fixture.target);
    const given = await info(createSm9ForgeryChallenge('reused-nonce', { pair: FIXTURE_PAIR }));
    expect(Object.keys(given).sort()).toEqual(['identity', 'message_1', 'message_2', 'signature_1', 'signature_2', 'target']);
    expect(given.identity).toBe('Alice');
    expect(bytesToHex(given.message_1)).toBe(bytesToHex(encode(fixture.message_1)));
    expect(bytesToHex(given.message_2)).toBe(bytesToHex(encode(fixture.message_2)));
    expect(bytesToHex(given.signature_1)).toBe(fixture.signature_1);
    expect(bytesToHex(given.signature_2)).toBe(fixture.signature_2);
    expect(bytesToHex(given.target)).toBe(bytesToHex(encode(fixture.target)));
    const shown = JSON.stringify(Object.values(given).map((value) => (typeof value === 'string' ? value : bytesToHex(value))));
    for (const secret of [fixture.ks.replace(/^0+/, ''), fixture.nonce.replace(/^0+/, ''), fixture.signer_key.slice(2, 66)]) {
      expect(shown).not.toContain(secret);
    }
  });

  it('reproduces the published signature and the independent fixture with the lab’s own signer', SLOW, async () => {
    expect(fixture.hid).toBe(1);
    expect(fixture.N).toBe(N.toString(16).padStart(64, '0'));
    expect(fixture.q).toBe(Q.toString(16).padStart(64, '0'));
    expect(fixture.ks).toBe(annexA.signature.ks);
    expect(fixture.nonce).toBe(annexA.signature.r);
    expect(fixture.annex.signature).toBe(annexA.signature.h + annexA.signature.sig_S_uncompressed);
    expect(bytesToHex(FIXTURE_PAIR.signatures[0])).toBe(fixture.signature_1);
    expect(bytesToHex(FIXTURE_PAIR.signatures[1])).toBe(fixture.signature_2);
    expect(sameNonce(FIXTURE_PAIR)).toBe(true);
    expect(FIXTURE_PAIR.nonces).toEqual([BigInt(`0x${fixture.nonce}`), BigInt(`0x${fixture.nonce}`)]);
    expect(`04${FIXTURE_PAIR.dsA.X.toString(16).padStart(64, '0')}${FIXTURE_PAIR.dsA.Y.toString(16).padStart(64, '0')}`)
      .toBe(fixture.signer_key);

    const game = createSm9ForgeryChallenge('reused-nonce', { pair: FIXTURE_PAIR });
    const S2 = bytes(fixture.signature_2).subarray(32);
    expect(bytesToHex(await computeH(game, encode(fixture.annex.message), bytes(fixture.nonce)))).toBe(fixture.annex.h);
    expect(bytesToHex(await mul(game, scalarBytes(N - 1n), S2))).toBe(fixture.minus_S2);
    expect(bytesToHex(await add(game, bytes(fixture.signature_1).subarray(32), bytes(fixture.minus_S2)))).toBe(fixture.s_difference);
    expect(bytesToHex(await mul(game, bytes(fixture.inverse_of_h2_minus_h1), bytes(fixture.s_difference)))).toBe(fixture.signer_key);
    expect(bytesToHex(await computeH(game, encode(fixture.target), bytes(fixture.forge_nonce)))).toBe(fixture.forged_h);

    const forged = evaluateForgery(answer(fixture.target, fixture.forged_signature), FIXTURE_PAIR);
    expect(forged.won).toBe(true);
    const control = evaluateForgery(answer(fixture.target, fixture.control_signature), FIXTURE_PAIR);
    expect(control).toMatchObject({ won: false, failure: 'HASH-MISMATCH', negatedVerifies: false });
    const negated = evaluateForgery(answer(fixture.target, fixture.forged_signature_negated_S), FIXTURE_PAIR);
    expect(negated).toMatchObject({ won: false, failure: 'HASH-MISMATCH', negatedVerifies: true });
  });

  it('is won by the recovery in fresh games, and never without the division or against fresh nonces', SLOW, async () => {
    for (let trial = 0; trial < 2; trial += 1) {
      const game = createSm9ForgeryChallenge('reused-nonce');
      expect(await game.finish(game.parseResult(await solve(game)))).toMatchObject({ won: true, title: 'Forged signature accepted' });
    }
    const control = createSm9ForgeryChallenge('reused-nonce');
    expect(await control.finish(control.parseResult(await solve(control, false))))
      .toMatchObject({ won: false, title: 'The verifier refused this signature' });
    const fresh = createSm9ForgeryChallenge('fresh-nonce');
    const lost = await fresh.finish(fresh.parseResult(await solve(fresh)));
    expect(lost).toMatchObject({ won: false, title: 'The verifier refused this signature' });
    expect(lost.detail).toContain('This signer drew a new nonce for each signature');
  });

  it('draws a new master key and new nonces for every game, and only the broken signer repeats a nonce', SLOW, () => {
    const [first, second] = [signPair('reused-nonce'), signPair('reused-nonce')];
    expect(first.ks).not.toBe(second.ks);
    expect(first.nonces[0]).not.toBe(second.nonces[0]);
    expect(bytesToHex(first.signatures[0])).not.toBe(bytesToHex(second.signatures[0]));
    expect(sameNonce(first) && sameNonce(second)).toBe(true);
    const fresh = signPair('fresh-nonce');
    expect(sameNonce(fresh)).toBe(false);
    expect([first.ks, second.ks, fresh.ks].every((ks) => ks >= 1n && ks < N)).toBe(true);
    for (const pair of [first, fresh]) {
      expect(pair.messages.map((message) => new TextDecoder().decode(message))).toEqual([...MESSAGES]);
      pair.signatures.forEach((signature, index) => {
        const S = { X: num(signature.subarray(33, 65)), Y: num(signature.subarray(65)), Z: 1n };
        expect(verify(pair.messages[index]!, 'Alice', { h: num(signature.subarray(0, 32)), S }, pair.Ppubs).accepted).toBe(true);
      });
    }
    // A forgery from one game names another game's master key: it fails in the next game.
    expect(evaluateForgery(answer(fixture.target, fixture.forged_signature), first)).toMatchObject({ isTarget: true, verifies: false, won: false });
  });

  it('needs the target message and an accepted signature, each on its own', SLOW, () => {
    const conditions = (message: string, signature: string): unknown => {
      const { isTarget, verifies, won } = evaluateForgery(answer(message, signature), FIXTURE_PAIR);
      return { isTarget, verifies, won };
    };
    expect(conditions(fixture.target, fixture.forged_signature)).toEqual({ isTarget: true, verifies: true, won: true });
    expect(conditions(fixture.message_1, fixture.signature_1)).toEqual({ isTarget: false, verifies: true, won: false });
    expect(conditions(fixture.message_2, fixture.forged_signature)).toEqual({ isTarget: false, verifies: false, won: false });
    expect(conditions(fixture.target, fixture.signature_1)).toEqual({ isTarget: true, verifies: false, won: false });
    expect(conditions(`${fixture.target} `, fixture.forged_signature)).toEqual({ isTarget: false, verifies: false, won: false });
  });

  it('names the first thing that went wrong in plain words', SLOW, () => {
    const explain = (message: string, signature: string, pair = FIXTURE_PAIR): string => {
      const { title, detail } = explainForgery(evaluateForgery(answer(message, signature), pair), pair);
      return `${title}: ${detail}`;
    };
    const h = fixture.forged_signature.slice(0, 64);
    const S = fixture.forged_signature.slice(64);
    expect(explain(fixture.target, fixture.forged_signature)).toBe(`Forged signature accepted: The lab’s verifier accepted your signature on “${TARGET}” as a signature by Alice. Alice never signed this message. The key came from two of her signatures.`);
    expect(explain(fixture.message_1, fixture.signature_1)).toContain('This is not the message to forge: The verifier accepts this signature, but Alice signed this message herself.');
    expect(explain(fixture.message_2, fixture.forged_signature)).toContain('This is not the message to forge: Return a signature on info()["target"], exactly these bytes');
    for (const outOfRange of [0n, N, (1n << 256n) - 1n]) {
      expect(explain(fixture.target, bytesToHex(scalarBytes(outOfRange)) + S)).toBe('The verifier refused this signature: h, the first 32 bytes of the signature, must be a number from 1 to N − 1.');
    }
    const offCurve = `04${'00'.repeat(31)}01${'00'.repeat(31)}01`;
    expect(explain(fixture.target, h + offCurve)).toContain('is not a point on the curve y² = x³ + 5');
    expect(explain(fixture.target, fixture.forged_signature_negated_S)).toContain('Your S is the negative of a valid one');
    expect(explain(fixture.target, fixture.control_signature)).toContain('Write S = [r − h]ds_A once for each of Alice’s two signatures');
    const fresh = fixturePair('fresh-nonce');
    expect(explain(fixture.target, fixture.control_signature, fresh)).toContain('This signer drew a new nonce for each signature');
  });

  it('stops the game on a wrong return type, a wrong argument or too many calls', SLOW, async () => {
    const game = createSm9ForgeryChallenge('reused-nonce', { pair: FIXTURE_PAIR });
    const good = { message: encode(TARGET), tag: bytes(fixture.forged_signature) };
    expect(game.parseResult(good)).toEqual({ message: good.message, signature: good.tag });
    for (const wrong of [null, 7, 'text', good.tag, [good.message, good.tag], { message: good.message }, { ...good, extra: 1 },
      { message: TARGET, tag: good.tag }, { message: good.message, tag: fixture.forged_signature }]) {
      expect(() => game.parseResult(wrong)).toThrow(/must return two bytes values: return message, signature/);
    }
    expect(() => game.parseResult({ ...good, tag: good.tag.subarray(0, 96) })).toThrow(/exactly 97 bytes.*Yours has 96 bytes/);
    expect(() => game.parseResult({ ...good, tag: new Uint8Array([...good.tag, 0]) })).toThrow(/exactly 97 bytes.*Yours has 98 bytes/);
    expect(() => game.parseResult({ ...good, tag: bytes(fixture.forged_signature.slice(0, 64) + '02' + fixture.forged_signature.slice(66)) }))
      .toThrow(/S, the last 65 bytes of the signature, must start with the byte 04/);
    const bigX = fixture.forged_signature.slice(0, 66) + Q.toString(16) + fixture.forged_signature.slice(130);
    expect(() => game.parseResult({ ...good, tag: bytes(bigX) })).toThrow(/x and y must be numbers below q/);
    const bigY = fixture.forged_signature.slice(0, 130) + Q.toString(16);
    expect(() => game.parseResult({ ...good, tag: bytes(bigY) })).toThrow(/x and y must be numbers below q/);
    expect(() => game.parseResult({ ...good, message: new Uint8Array(MESSAGE_LIMIT + 1) })).toThrow(/at most 1024 bytes, but it has 1025/);
    expect(game.parseResult({ ...good, message: new Uint8Array(MESSAGE_LIMIT) }).message).toHaveLength(MESSAGE_LIMIT);

    const S1 = bytes(fixture.signature_1).subarray(32);
    const refused = async (name: string, argument: unknown, says: RegExp): Promise<void> => {
      const fresh = createSm9ForgeryChallenge('reused-nonce', { pair: FIXTURE_PAIR });
      await expect(fresh.oracles[name]!(argument)).rejects.toThrow(says);
      await expect(fresh.oracles.info!([])).rejects.toThrow(/ended/);
    };
    await refused('info', 'please', /nothing between the parentheses/);
    await refused('info', null, /nothing between the parentheses/);
    await refused('info', [1], /nothing between the parentheses/);
    await refused('g1_add', S1, /g1_add\(P, Q\) with exactly two values/);
    await refused('g1_add', [S1, S1, S1], /exactly two values/);
    await refused('g1_add', [S1, bytes(`04${'00'.repeat(31)}01${'00'.repeat(31)}01`)], /Q in g1_add\(P, Q\) is not a point of G1/);
    await refused('g1_add', [S1.subarray(1), S1], /P in g1_add\(P, Q\) must be exactly 65 bytes.*64 bytes/);
    await refused('g1_add', [S1, new Uint8Array([...S1, 0])], /Q in g1_add\(P, Q\) must be exactly 65 bytes.*66 bytes/);
    await refused('g1_add', [Array.from(S1), S1], /P in g1_add\(P, Q\) must be bytes/);
    await refused('g1_add', [S1, bytes(fixture.signature_1.slice(64, 130) + (Q - num(S1.subarray(33))).toString(16).padStart(64, '0'))], /point at infinity/);
    await refused('g1_mul', [scalarBytes(0n), S1], /from 1 to N − 1\. Reduce it mod N first/);
    await refused('g1_mul', [scalarBytes(N), S1], /from 1 to N − 1/);
    await refused('g1_mul', [new Uint8Array(31).fill(1), S1], /k in g1_mul\(k, P\) must be a number as exactly 32 bytes/);
    await refused('g1_mul', [5, S1], /exactly 32 bytes/);
    await refused('compute_h', [TARGET, scalarBytes(1n)], /message in compute_h\(message, r\) must be bytes, not text/);
    await refused('compute_h', [new Uint8Array(MESSAGE_LIMIT + 1), scalarBytes(1n)], /at most 1024 bytes/);
    await refused('compute_h', [encode(TARGET), scalarBytes(0n)], /r in compute_h\(message, r\) must be a number from 1 to N − 1/);

    const busy = createSm9ForgeryChallenge('reused-nonce', { pair: FIXTURE_PAIR });
    for (let index = 0; index < CALL_LIMIT; index += 1) {
      await (index % 2 === 0 ? busy.oracles.info!([]) : busy.oracles.g1_mul!([scalarBytes(2n), S1]));
    }
    await expect(busy.oracles.info!([])).rejects.toThrow(/at most 16 calls/);
  });

  it('records the answer, both conditions and Alice’s key after the game', SLOW, async () => {
    const game = createSm9ForgeryChallenge('reused-nonce', { pair: FIXTURE_PAIR });
    const outcome = await game.finish(game.parseResult({ message: encode(TARGET), tag: bytes(fixture.forged_signature) }));
    expect(outcome.record).toEqual({
      exercise: 'reused-nonce',
      identity: 'Alice',
      target: TARGET,
      returned_message: bytesToHex(encode(TARGET)),
      returned_signature: fixture.forged_signature,
      is_target: true,
      verifier: 'accept',
      verifier_failure: 'none',
      signer_key: fixture.signer_key,
      same_nonce_in_both_signatures: true,
    });
    const fresh = fixturePair('fresh-nonce');
    const other = createSm9ForgeryChallenge('fresh-nonce', { pair: fresh });
    const lost = await other.finish(other.parseResult({ message: encode(fixture.message_1), tag: bytes(fixture.control_signature) }));
    expect(lost.record).toMatchObject({
      exercise: 'fresh-nonce',
      is_target: false,
      verifier: 'reject',
      verifier_failure: 'HASH-MISMATCH',
      same_nonce_in_both_signatures: false,
    });
  });
});
