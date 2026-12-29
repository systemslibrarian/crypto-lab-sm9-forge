import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import reusedNonceSolution from '../python/solutions/reused_nonce.py?raw';
import reusedNonceStarter from '../python/starters/reused_nonce.py?raw';
import { CALL_LIMIT, createSm9ForgeryChallenge, type ForgeryAnswer } from './challenge/sm9-forgery';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function forge() { return { message: new Uint8Array(), tag: new Uint8Array(97) }; }';

const FORGERY_SUCCESS = 'Success is the share of fresh games you won. A game counts as won only when your message is exactly the message to forge and this lab’s SM9 verifier accepts your signature for Alice under that game’s master key. The result is about the two signers in this lab: the deliberately broken one and the normal one. It says nothing about any real SM9 software.';

const INPUT_HINT = 'Return two bytes values, the message to forge and its signature: return message, signature. The signature is 97 bytes: the number h as 32 bytes, most significant byte first, then the point S as 65 bytes (04, x, y).';

const API_HINT = 'def forge(oracle) -> tuple[bytes, bytes]. oracle.info() returns a dictionary with "identity", "message_1", "signature_1", "message_2", "signature_2" and "target", the message to forge. Free helpers: oracle.g1_add(P, Q) returns the point P + Q. oracle.g1_mul(k, P) returns the point [k]P, where k is 32 bytes for a number from 1 to N − 1. oracle.compute_h(message, r) returns h = H2(message ‖ g^r) as 32 bytes, where r is 32 bytes for a number from 1 to N − 1 and the message has at most 1,024 bytes. A point is 65 bytes: 04, x, y.';

const BUDGET = `info() and the three helpers are free. You may make up to ${CALL_LIMIT} calls per game in total. You return one answer per game.`;

const READING = [
  {
    href: 'https://openstd.samr.gov.cn/bzgk/std/std_list_type?p.p2=38635',
    label: 'GB/T 38635.2-2020, SM9 Part 2: Algorithms, including the digital signature (official publication)',
  },
];

export const reusedNonce: StudentExercise<ForgeryAnswer> = {
  id: 'sm9-reused-nonce',
  label: 'Recover the key from a reused nonce, then forge',
  description:
    'A broken signer used the same secret nonce r for two of Alice’s messages. The lab’s verifier accepts both signatures.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'forgery', explanation: FORGERY_SUCCESS },
  card: {
    construction:
      'SM9 signatures, made with this lab’s own signing code. Alice’s signing key ds_A is a point of the group G1. To sign a message M, the signer picks a secret nonce r from 1 to N − 1, computes the number h = H2(M ‖ g^r), where g is fixed by the master public key, and computes the point S = [r − h]ds_A. The signature is the pair (h, S). This signer is deliberately broken: it signs both messages with one nonce.',
    game:
      'You receive Alice’s two messages, their two signatures and a third message. Return the third message with a signature that the verifier accepts for Alice. The helpers do the curve and pairing work. You only need whole numbers mod N: +, −, · and one inverse.',
    budget: BUDGET,
    predict:
      'Each signature gives one equation with two unknowns, r and ds_A. Before you run anything, decide how often two signatures with one shared nonce give away the key: never, sometimes or always.',
    notes: [
      '[k]P means the point P added to itself k times. k is a number mod N, the number of points in G1.',
      'The starter has the number N, a function number() that reads 32 bytes as a number, and a function scalar() that writes a number mod N as 32 bytes. scalar(-1) is N − 1, so oracle.g1_mul(scalar(-1), P) is the point −P.',
      'To divide by x mod N, multiply by its inverse, pow(x, -1, N). The operators / and // do not divide mod N.',
      'The key you recover is a point, not a number. That is enough: S = [r − h]ds_A needs only the point.',
      'Step 5 of this page shows the finished formula. Use it only to check your own.',
    ],
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: reusedNonceStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: reusedNonceSolution,
    title: 'Subtract the two signatures, divide by h2 − h1, then sign',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'S1 = [r − h1]ds_A and S2 = [r − h2]ds_A use the same r, so S1 − S2 = [h2 − h1]ds_A, and r cancels. Multiplying that point by the inverse of h2 − h1 mod N gives ds_A itself. With ds_A the program signs like Alice’s own software: it picks a new nonce, asks for h and computes S = [r − h]ds_A. The verifier cannot tell this signature from one of hers. The fix is in the signer, not in the verifier: a signer that draws a new secret nonce for every signature leaves r1 and r2 in S1 − S2, as the second exercise shows.',
  },
  createGame: () => createSm9ForgeryChallenge('reused-nonce'),
};

export const freshNonce: StudentExercise<ForgeryAnswer> = {
  id: 'sm9-fresh-nonce',
  label: 'Run the same attack against fresh nonces',
  description:
    'This signer draws a new random nonce for every signature, as SM9 requires. Everything else is the same as in the first exercise.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'forgery', explanation: FORGERY_SUCCESS },
  card: {
    construction:
      'The same signing code, the same kind of master key and the same three messages. The only difference: the signer draws a new random nonce r from 1 to N − 1 for each signature.',
    game:
      'You receive the same public values as in the first exercise. Run your program from the first exercise here without changing it.',
    budget: BUDGET,
    predict:
      'Before you run it, write down S1 − S2 for two different nonces r1 and r2. Does multiplying it by the inverse of h2 − h1 still give ds_A?',
    notes: ['Here no program should be able to recover the key from these two signatures. Explain in one sentence why yours loses.'],
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: reusedNonceStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: reusedNonceSolution,
    title: 'The same program, now against fresh nonces',
    prediction: 'No fresh game is won: 0% success.',
    explanation:
      'Now S1 − S2 = [(r1 − h1) − (r2 − h2)]ds_A. The two unknown nonces no longer cancel, so the program computes [1 + (r1 − r2)/(h2 − h1)]ds_A instead of ds_A, and a signature made with that point fails the verifier. Two equations with three unknowns, ds_A, r1 and r2, do not give away the key.',
  },
  createGame: () => createSm9ForgeryChallenge('fresh-nonce'),
};

/**
 * The page's Content-Security-Policy was loosened for the Python runner. Students are told what
 * changed, why, and what is still forbidden, right under the editor.
 */
export const SECURITY_NOTE =
  'This page’s security policy (its Content Security Policy: the list of what the browser may load and run here) was stricter before the Challenge: it ran only scripts that the page named in advance. Now it also runs WebAssembly, background workers and scripts that the page makes for itself while it runs, so that your Python can run in this page. A script written inside the page still runs only if the policy names it. It still blocks scripts, styles, images and data from every other site, and it still blocks eval(), which runs a piece of text as JavaScript code.';

function adaptPanel(panel: HTMLElement): void {
  const note = document.createElement('p');
  note.id = 'student-security-note';
  note.className = 'field-hint';
  note.textContent = SECURITY_NOTE;
  panel.querySelector('#student-runtime-help')?.after(note);
  // The panel's table already sits in a named, keyboard-reachable scroller. This lab calls that
  // wrapper .table-wrap, and its accessibility gate looks for that name.
  for (const scroller of panel.querySelectorAll('.student-table-scroll')) scroller.classList.add('table-wrap');
}

export function mountSm9ForgeChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [reusedNonce, freshNonce],
    kind: 'Forge',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Recover Alice’s SM9 signing key from two of her signatures, then sign a message she never signed.',
    intro:
      'Step 5 recovered Alice’s key from two signatures that share a nonce, the secret random number that a signer picks for each signature. Now you write that attack yourself in Python and measure how often it works. Your program returns a signature on a third message, and this lab’s verifier must accept it. A second exercise runs the same program against a signer that draws a new nonce for every signature.',
    rules:
      `Every game makes a new master key, a new signing key for Alice and new nonces. You win a game when your message is exactly the message to forge and the lab’s own SM9 verifier accepts your signature for Alice. You may make ${CALL_LIMIT} calls per game in total to info() and the three helpers. An exception, a wrong return type, a broken rule or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with a new master key and new signatures. Your Python runs inside this page, in a separate worker. The helpers run the lab’s own curve and pairing code. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows the calls your program made in the last game, what came back, and what the verifier decided. Alice’s key and the nonces are never shown to your program.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write down how often you expect each exercise to succeed.',
        'Run the starter. It returns a genuine signature by Alice, and still you do not win. Explain why.',
        'Write S = [r − h]ds_A for both signatures and find ds_A on paper. Then write the program and compare your measured success with your prediction.',
        'Run the same program in the second exercise and explain why it now loses.',
        'Say in one sentence what an SM9 signer must do with its nonce, and why one shared nonce is enough to lose the key.',
      ],
      handIn: 'Hand in your program, one exported experiment file for each exercise, and your answers to the last two steps.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'sm9-forge-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'sm9-forge-challenge.json',
    onMount: adaptPanel,
  });
}
