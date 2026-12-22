/**
 * Challenge game: sign a message that Alice never signed, with a key recovered from two of her
 * SM9 signatures.
 *
 * Every game makes a new master signature key, extracts Alice's signing key ds_A with the lab's
 * own extractSignKey, and signs the same two messages with the lab's own sign(). In the first
 * exercise the signer is the broken one from step 5: it hands one nonce r to both signatures. In
 * the second exercise sign() draws a new random nonce for every signature, as SM9 requires.
 *
 * The student's program receives only public values. Three free helpers do the arithmetic that
 * Python's standard library cannot: adding points of G1, multiplying a point by a number, and
 * the signing step h = H2(M ‖ g^r, N), which needs the pairing. Each helper calls the lab's own
 * functions. The answer is judged by the lab's own verify().
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { fp12_new, fp12_pow, point_add, point_is_on_curve, point_new } from '../vendor/gmssl-sm9.js';
import { HID, N, Q } from '../sm9/params';
import { extractSignKey, generatorP1, mulG1, signMasterKeyPair, toFieldHex } from '../sm9/extract';
import { H2, bytesToHex, concatBytes, hexToBytes } from '../sm9/hash';
import { pairing, toAffineG1 } from '../sm9/pairing';
import type { G1Point, G2Point, Gt } from '../sm9/pairing';
import { fp12ToOctets, randomNonce, sign, signatureToHex, verify } from '../sm9/sign';
import type { Sm9Signature, VerifyFailure } from '../sm9/sign';

/** Which signer made the two signatures: the broken one, or the lab's normal one. */
export type Signer = 'reused-nonce' | 'fresh-nonce';

/** One game allows this many calls in total to info() and the three helpers. */
export const CALL_LIMIT = 16;
/** The longest message that compute_h() takes and that an answer may carry, in bytes. */
export const MESSAGE_LIMIT = 1024;
/** h as 32 bytes, then S as 65 bytes: 04, x, y. The encoding of GM/T 0044.5 Annex A. */
export const SIGNATURE_BYTES = 97;
export const POINT_BYTES = 65;
export const SCALAR_BYTES = 32;
/** The signer, at hid 0x01, as in GM/T 0044.5 Annex A and in step 5 of this page. */
export const IDENTITY = 'Alice';
/** The two messages Alice signs and the message to forge: the defaults of step 5. */
export const MESSAGES: readonly [string, string] = ['Release the build at 09:00.', 'Release the build at 17:00.'];
export const TARGET = 'Grant the deploy key to the bearer of this note.';

/** One master key, Alice's two signatures and the secrets that made them. */
export interface SignedPair {
  readonly signer: Signer;
  /** The master signature key ks. It never reaches the student's program. */
  readonly ks: bigint;
  readonly Ppubs: G2Point;
  /** Alice's signing key. It never reaches the student's program. */
  readonly dsA: G1Point;
  /** The nonces of the two signatures. They never reach the student's program. */
  readonly nonces: readonly [bigint, bigint];
  readonly messages: readonly [Uint8Array, Uint8Array];
  /** Each signature is 97 bytes: h, then S. */
  readonly signatures: readonly [Uint8Array, Uint8Array];
}

export interface SignOptions {
  /** A fixed master key for tests. Real games always draw a new one. */
  readonly ks?: bigint;
  /** A fixed nonce for the broken signer in tests. Real games always draw a new one. */
  readonly nonce?: bigint;
}

const encoder = new TextEncoder();

function toNumber(bytes: Uint8Array): bigint {
  return bytes.length === 0 ? 0n : BigInt(`0x${bytesToHex(bytes)}`);
}

/** A number below 2^256 as 32 bytes, most significant byte first. */
export function scalarBytes(value: bigint): Uint8Array {
  return hexToBytes(toFieldHex(value));
}

/** A point of G1 as 65 bytes: 04, x, y. */
export function pointBytes(point: G1Point): Uint8Array {
  return hexToBytes(`04${toFieldHex(point.X)}${toFieldHex(point.Y)}`);
}

/** A signature as 97 bytes: h, then S. */
export function signatureBytes(signature: Sm9Signature): Uint8Array {
  const { h, S } = signatureToHex(signature);
  return hexToBytes(h + S);
}

/** Sign the two messages with one signer, using the lab's own extraction and signing code. */
export function signPair(signer: Signer, options: SignOptions = {}): SignedPair {
  const messages: [Uint8Array, Uint8Array] = [encoder.encode(MESSAGES[0]), encoder.encode(MESSAGES[1])];
  for (;;) {
    const ks = options.ks ?? randomNonce();
    const master = signMasterKeyPair(ks);
    const extracted = extractSignKey(master, IDENTITY, { hid: HID.SIGN });
    // t1 = 0 needs a new master key (GM/T 0044.2 clause 5.3); the chance is about 2^-256.
    if (!extracted.ok) {
      if (options.ks !== undefined) throw new Error('This master key cannot issue a key for Alice.');
      continue;
    }
    const nonce = options.nonce ?? randomNonce();
    // Without a nonce option, sign() draws a new random nonce for every signature.
    const signing = signer === 'reused-nonce' ? { nonce: () => nonce } : {};
    const first = sign(messages[0], extracted.dsA, master.Ppubs, signing);
    const second = sign(messages[1], extracted.dsA, master.Ppubs, signing);
    return {
      signer,
      ks,
      Ppubs: master.Ppubs,
      dsA: extracted.dsA,
      nonces: [first.r, second.r],
      messages,
      signatures: [signatureBytes(first.signature), signatureBytes(second.signature)],
    };
  }
}

/** The signer used one nonce for both messages. */
export function sameNonce(pair: SignedPair): boolean {
  return pair.nonces[0] === pair.nonces[1];
}

/** The parts of a returned signature that the verifier reads. */
export interface ForgeryAnswer {
  readonly message: Uint8Array;
  readonly signature: Uint8Array;
}

export interface ForgeryEvaluation {
  /** The returned message is exactly the target message of this game. */
  readonly isTarget: boolean;
  /** The lab's verifier accepts the signature for Alice under this game's master public key. */
  readonly verifies: boolean;
  readonly failure: VerifyFailure | null;
  /** The verifier would accept the same h with −S: the key used was −ds_A. */
  readonly negatedVerifies: boolean;
  readonly won: boolean;
}

function readSignature(signature: Uint8Array): Sm9Signature {
  const x = toNumber(signature.subarray(33, 65));
  const y = toNumber(signature.subarray(65, 97));
  return { h: toNumber(signature.subarray(0, 32)), S: { X: x, Y: y, Z: 1n } };
}

function runVerifier(message: Uint8Array, signature: Sm9Signature, pair: SignedPair) {
  return verify(message, IDENTITY, signature, pair.Ppubs, { hid: HID.SIGN });
}

/** Judge one answer with the lab's verifier and state each win condition separately. */
export function evaluateForgery(answer: ForgeryAnswer, pair: SignedPair): ForgeryEvaluation {
  const isTarget = bytesToHex(answer.message) === bytesToHex(encoder.encode(TARGET));
  const signature = readSignature(answer.signature);
  const checked = runVerifier(answer.message, signature, pair);
  let negatedVerifies = false;
  if (checked.failure === 'HASH-MISMATCH') {
    const negated = { h: signature.h, S: { ...signature.S, Y: (Q - signature.S.Y) % Q } };
    negatedVerifies = runVerifier(answer.message, negated, pair).accepted;
  }
  return {
    isTarget,
    verifies: checked.accepted,
    failure: checked.failure,
    negatedVerifies,
    won: isTarget && checked.accepted,
  };
}

/** Say what happened in plain words, naming the first condition that failed. */
export function explainForgery(
  result: ForgeryEvaluation,
  pair: SignedPair,
): { readonly title: string; readonly detail: string } {
  if (result.won) {
    return {
      title: 'Forged signature accepted',
      detail: `The lab’s verifier accepted your signature on “${TARGET}” as a signature by Alice. Alice never signed this message. The key came from two of her signatures.`,
    };
  }
  if (!result.isTarget) {
    return {
      title: 'This is not the message to forge',
      detail: result.verifies
        ? `The verifier accepts this signature, but Alice signed this message herself. Return a signature on info()["target"]: “${TARGET}”.`
        : `Return a signature on info()["target"], exactly these bytes: “${TARGET}”.`,
    };
  }
  const title = 'The verifier refused this signature';
  if (result.failure === 'H-OUT-OF-RANGE') {
    return { title, detail: 'h, the first 32 bytes of the signature, must be a number from 1 to N − 1.' };
  }
  if (result.failure === 'S-NOT-ON-CURVE') {
    return { title, detail: 'S, the last 65 bytes of the signature, is not a point on the curve y² = x³ + 5. Use a point that g1_add or g1_mul returned.' };
  }
  if (result.negatedVerifies) {
    return {
      title,
      detail: 'Your S is the negative of a valid one, so the point you used as the key is −ds_A. One of your subtractions is the wrong way round.',
    };
  }
  return {
    title,
    detail: sameNonce(pair)
      ? 'h does not match the rest of the signature. Write S = [r − h]ds_A once for each of Alice’s two signatures and check each step from there to your point for ds_A. Then check that your own S uses the same nonce r that you gave to compute_h.'
      : 'h does not match the rest of the signature. This signer drew a new nonce for each signature, so S1 − S2 = [(r1 − h1) − (r2 − h2)]ds_A still contains two unknown nonces. Dividing by h2 − h1 does not remove them, so ds_A stays hidden.',
  };
}

const RETURN_SHAPE =
  'forge(oracle) must return two bytes values: return message, signature. The signature is 97 bytes: h (32 bytes), then S (65 bytes: 04, x, y).';

function isPlainObject(raw: unknown): raw is Record<string, unknown> {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw) || raw instanceof Uint8Array) return false;
  const prototype: unknown = Object.getPrototypeOf(raw);
  return prototype === Object.prototype || prototype === null;
}

/**
 * Check a point's shape: 65 bytes, the byte 04, then x and y below q. Whether it lies on the
 * curve is a separate question: the helpers refuse such a point, the verifier judges it.
 */
function readPointShape(value: unknown, where: string): G1Point {
  if (!(value instanceof Uint8Array)) {
    throw new Error(`${where} must be bytes: a point as 65 bytes, 04 then x and y.`);
  }
  if (value.length !== POINT_BYTES) {
    throw new Error(`${where} must be exactly 65 bytes (04, then x and y), but it has ${value.length} bytes.`);
  }
  if (value[0] !== 4) throw new Error(`${where} must start with the byte 04, then x and y.`);
  const point = { X: toNumber(value.subarray(1, 33)), Y: toNumber(value.subarray(33, 65)), Z: 1n };
  if (point.X >= Q || point.Y >= Q) throw new Error(`${where}: x and y must be numbers below q.`);
  return point;
}

function readPoint(value: unknown, where: string): G1Point {
  const point = readPointShape(value, where);
  if (!point_is_on_curve(point)) throw new Error(`${where} is not a point of G1: it is not on the curve y² = x³ + 5.`);
  return point;
}

function readScalar(value: unknown, where: string): bigint {
  if (!(value instanceof Uint8Array) || value.length !== SCALAR_BYTES) {
    throw new Error(`${where} must be a number as exactly 32 bytes, most significant byte first: k.to_bytes(32, "big").`);
  }
  const number = toNumber(value);
  if (number < 1n || number > N - 1n) {
    throw new Error(`${where} must be a number from 1 to N − 1. Reduce it mod N first. 0 is not allowed.`);
  }
  return number;
}

function readMessage(value: unknown, where: string): Uint8Array {
  if (typeof value === 'string') {
    throw new Error(`${where} must be bytes, not text. Use "your text".encode() or the bytes from info().`);
  }
  if (!(value instanceof Uint8Array)) throw new Error(`${where} must be bytes.`);
  if (value.length > MESSAGE_LIMIT) {
    throw new Error(`${where} may have at most ${MESSAGE_LIMIT} bytes, but it has ${value.length} bytes.`);
  }
  return value;
}

/** Two arguments arrive as a list of two values. */
function readTwo(argument: unknown, call: string): [unknown, unknown] {
  if (!Array.isArray(argument) || argument.length !== 2) throw new Error(`Call ${call} with exactly two values.`);
  return [argument[0], argument[1]];
}

function readAnswer(raw: unknown): ForgeryAnswer {
  if (!isPlainObject(raw)) throw new Error(RETURN_SHAPE);
  const keys = Reflect.ownKeys(raw);
  if (keys.length !== 2 || !keys.includes('message') || !keys.includes('tag')) throw new Error(RETURN_SHAPE);
  const { message, tag } = raw;
  if (!(message instanceof Uint8Array) || !(tag instanceof Uint8Array)) throw new Error(RETURN_SHAPE);
  readMessage(message, 'The returned message');
  if (tag.length !== SIGNATURE_BYTES) {
    throw new Error(`The signature must be exactly 97 bytes: h (32 bytes), then S (65 bytes: 04, x, y). Yours has ${tag.length} bytes.`);
  }
  readPointShape(tag.subarray(32), 'S, the last 65 bytes of the signature,');
  return { message, signature: tag };
}

export interface Sm9ForgeryOptions {
  /** Fixed signatures for tests. Real games always make a new master key and new signatures. */
  readonly pair?: SignedPair;
}

/** One fresh game for the browser Challenge. */
export function createSm9ForgeryChallenge(
  signer: Signer,
  options: Sm9ForgeryOptions = {},
): StudentGame<ForgeryAnswer> {
  const pair = options.pair ?? signPair(signer);
  const info: WireValue = {
    identity: IDENTITY,
    message_1: pair.messages[0],
    signature_1: pair.signatures[0],
    message_2: pair.messages[1],
    signature_2: pair.signatures[1],
    target: encoder.encode(TARGET),
  };
  // g = e(P1, Ppub-s), signing step A1. Computed once, on the first call to compute_h.
  let g: Gt | null = null;

  return createBudgetedGame<ForgeryAnswer>({
    budget: 0,
    publicLimit: CALL_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          // A call with no argument arrives as an empty list.
          const empty = Array.isArray(argument) && argument.length === 0;
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return info;
        },
      },
      g1_add: {
        counted: false,
        run(argument: unknown): WireValue {
          const [first, second] = readTwo(argument, 'oracle.g1_add(P, Q)');
          const p = readPoint(first, 'P in g1_add(P, Q)');
          const q = readPoint(second, 'Q in g1_add(P, Q)');
          const sum = point_new();
          point_add(sum, p, q);
          const affine = toAffineG1(sum);
          if (affine.Z === 0n) throw new Error('P + Q is the point at infinity: Q is −P. It has no x and y, so it cannot be returned.');
          return pointBytes(affine);
        },
      },
      g1_mul: {
        counted: false,
        run(argument: unknown): WireValue {
          const [first, second] = readTwo(argument, 'oracle.g1_mul(k, P)');
          const k = readScalar(first, 'k in g1_mul(k, P)');
          return pointBytes(mulG1(k, readPoint(second, 'P in g1_mul(k, P)')));
        },
      },
      compute_h: {
        counted: false,
        run(argument: unknown): WireValue {
          const [first, second] = readTwo(argument, 'oracle.compute_h(message, r)');
          const message = readMessage(first, 'message in compute_h(message, r)');
          const r = readScalar(second, 'r in compute_h(message, r)');
          g ??= pairing(pair.Ppubs, generatorP1());
          const w = fp12_new();
          fp12_pow(w, g, r);
          return scalarBytes(H2(concatBytes(message, fp12ToOctets(w)), N).h);
        },
      },
    },
    parseResult: readAnswer,
    judge(answer: ForgeryAnswer): KitJudgement {
      const result = evaluateForgery(answer, pair);
      return {
        won: result.won,
        ...explainForgery(result, pair),
        record: {
          exercise: signer,
          identity: IDENTITY,
          target: TARGET,
          returned_message: bytesToHex(answer.message),
          returned_signature: bytesToHex(answer.signature),
          is_target: result.isTarget,
          verifier: result.verifies ? 'accept' : 'reject',
          verifier_failure: result.failure ?? 'none',
          signer_key: bytesToHex(pointBytes(pair.dsA)),
          same_nonce_in_both_signatures: sameNonce(pair),
        },
      };
    },
  });
}
