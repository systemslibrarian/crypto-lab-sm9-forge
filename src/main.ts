/**
 * Mounts the five exhibits as the five steps of one guided lab, plus the security
 * level note that closes the page.
 *
 * THE ORDER IS AN ARGUMENT, NOT A LAYOUT. SM3 first because it is the cheapest
 * honest check and everything downstream is arithmetic on its output; extraction
 * second because it is the mechanism the whole scheme turns on; the protocols
 * third because they are what the mechanism is for; the KGC's two powers fourth
 * because they follow from the mechanism rather than from any protocol; and the
 * break last because it is the only exhibit that needs a mistake rather than a
 * design. src/ui/lab.ts gates them in that order and explains why it gates
 * anything at all.
 *
 * WHY THE SECURITY NOTE DOES NOT ASSIGN SM9 A RANGE. The cited 110-bit figure is
 * family-level for BN curves with a 256-bit prime. The cited 100-bit calculation
 * is for the different parameter u = -(2^62 + 2^55 + 1), not SM9's
 * t = 0x600000000058f98a. Both remain useful context, but neither is a concrete
 * evaluation of SM9's parameter.
 *
 * Note what is NOT carried across: crypto-lab-pairing-gate publishes a figure for
 * BLS12-381, which is a different curve with a different embedding degree. A
 * number that belongs to another curve is exactly the kind of inheritance this
 * fleet keeps having to correct.
 */
import { buildPane1 } from './ui/pane1-parameters';
import { buildPane2 } from './ui/pane2-extraction';
import { buildPane3 } from './ui/pane3-protocols';
import { buildPane4 } from './ui/pane4-escrow';
import { buildPane5 } from './ui/pane5-break';
import { buildLab } from './ui/lab';
import { mountSm9ForgeChallenge } from './student-challenge';
import type { StepSpec } from './ui/lab';
import { detailsEl, el, heading, note, pane, para, tableEl } from './ui/dom';

const PAIRING_GATE = 'https://systemslibrarian.github.io/crypto-lab-pairing-gate/';
const EF_BN254_WARNING = 'https://blog.ethereum.org/2026/12/06/bn254-security-warning';

/**
 * Related post-exTNFS evidence, with the parameter scope kept attached to each
 * figure. Neither paper concretely evaluates SM9's parameter, so this note does
 * not turn the two numbers into an SM9 range.
 */
function buildSecurityLevelNote(): HTMLElement {
  const { root, body } = pane(
    'NOTE',
    'Security estimates — related BN-family evidence',
    'Family-level and different-parameter analyses; neither is a concrete SM9 estimate',
    'security-note',
  );

  body.appendChild(
    para(
      'SM9 is built on a BN curve with a 256-bit prime and embedding degree 12, using '
        + 't = 0x600000000058f98a. The extended tower number field sieve forced a reevaluation of '
        + 'the old generic 128-bit label. Menezes–Sarkar–Singh give a family-level estimate for '
        + '256-bit-prime BN curves. Barbulescu–Duquesne calculate a different BN instance, '
        + 'u = −2^62 − 2^55 − 1. These figures provide related context; they are not two concrete '
        + 'measurements of the SM9 parameter.',
    ),
  );

  body.appendChild(
    tableEl(
      ['Estimate', 'What the source says', 'Source'],
      [
        [
          el('span', { text: '110 bits', testid: 'security-mss-figure' }),
          el('span', {
            text: 'family-level conservative estimate for BN curves with a 256-bit prime',
            testid: 'security-mss-quote',
          }),
          el('span', {
            text: 'A. Menezes, P. Sarkar and S. Singh, "Challenges with Assessing the Impact of NFS '
              + 'Advances on the Security of Pairing-based Cryptography", IACR ePrint 2016/1102, Remark 6',
            testid: 'security-mss-source',
          }),
        ],
        [
          el('span', { text: '100 bits', testid: 'security-bd-figure' }),
          el('span', {
            text: '99.69-bit calculation for u = −2^62 − 2^55 − 1 (not SM9\'s t)',
            testid: 'security-bd-quote',
          }),
          el('span', {
            text: 'R. Barbulescu and S. Duquesne, "Updating Key Size Estimations for Pairings", '
              + 'IACR ePrint 2017/334, section 5.2',
            testid: 'security-bd-source',
          }),
        ],
      ],
      'security-table',
      'Two related post-exTNFS figures, with their parameter scopes',
    ),
  );

  body.appendChild(
    note(
      [
        el('strong', { text: 'Do not read these as an SM9 range. ' }),
        'The 110-bit statement is family-level, and the 100-bit worked estimate uses a different BN '
          + 'parameter. Together they explain why a generic 128-bit label needs reevaluation; they do '
          + 'not establish a concrete lower and upper bound for SM9. A concrete SM9 figure needs an '
          + 'analysis that names and evaluates t = 0x600000000058f98a.',
      ],
      false,
      'security-range',
    ),
  );

  body.appendChild(
    note(
      [
        'What a bilinear pairing is, and why the embedding degree decides where the discrete logarithm '
          + 'has to be hard, is a different exhibit: ',
        el('a', {
          text: 'crypto-lab-pairing-gate',
          attrs: { href: PAIRING_GATE, target: '_blank', rel: 'noopener' },
          testid: 'security-pairing-gate-link',
        }),
        '. Any security figure published there belongs to the curve that exhibit is about and does not '
          + 'transfer to BN256 — a number carried across from an adjacent curve looks exactly like a '
          + 'derived one on the page.',
      ],
      false,
      'security-scope',
    ),
  );

  body.appendChild(
    note(
      [
        el('strong', { text: 'BN254 is a different curve. ' }),
        'On 6 December 2026 the Ethereum Foundation said BN254 (Ethereum\'s alt_bn128) should be '
          + 'treated as insecure. SM9\'s BN256 curve is not BN254: it has a different seed and b = 5 '
          + 'rather than 3, and the warning does not name it. That is not a statement that SM9\'s curve '
          + 'is unaffected. Source: ',
        el('a', {
          text: 'Ethereum Foundation, BN254 security warning (6 December 2026)',
          attrs: { href: EF_BN254_WARNING, target: '_blank', rel: 'noopener' },
          testid: 'security-bn254-link',
        }),
        '.',
      ],
      false,
      'security-bn254',
    ),
  );

  body.appendChild(heading('What this page is not a statement about'));
  body.appendChild(
    para(
      'Nothing on this page is an attack on the curve or on the pairing, and nothing here compares '
        + 'SM9\'s strength with Boneh-Franklin\'s, ECDSA\'s or BLS\'s. The two exhibits that end in an '
        + 'alarm — the KGC\'s two powers in pane 4, and the reused-nonce recovery in pane 5 — are a '
        + 'property of the design and an implementation mistake respectively, and neither is a weakness '
        + 'in the underlying mathematics.',
    ),
  );

  body.appendChild(heading('Further reading'));
  body.appendChild(el('p', {}, [
    el('a', {
      text: 'Curve status · Dec 2026',
      attrs: {
        href: 'https://github.com/systemslibrarian/crypto-lab/blob/main/docs/curve-status-2026-12.md',
        target: '_blank', rel: 'noopener',
      },
    }),
    ' — shared dated notice and source links.',
  ]));

  return root;
}

/**
 * The limits of this lab's own verification, inside the lab.
 *
 * These were in the README and nowhere on the page, which is the wrong way round:
 * the reader who most needs them is the one looking at a screen of green badges,
 * and they are not reading the repository. Each line names a specific thing that
 * was NOT established, because "this is a teaching demo" is a disclaimer and
 * these are facts.
 */
function buildEvidenceLimits(): HTMLElement {
  return detailsEl(
    'Evidence and limits — what this lab did not establish',
    [
      para(
        'Everything on this page is computed in the browser and compared against values printed in '
          + 'historical GM/T 0044.5-2016 Annex A–D or produced by implementations sharing no code '
          + 'with this one. That is a real '
          + 'standard of evidence and it has edges. These are the edges.',
      ),
      el('ul', { class: 'limits' }, [
        el('li', {}, [
          el('strong', { text: 'The Fp12 pairing values rest on one engine. ' }),
          'Three implementations agree on every non-pairing value, but g, w, u and w′ are the '
            + 'standard\'s printed values agreeing with one runtime pairing engine — not two '
            + 'independent pairing engines agreeing with each other. No second browser-capable SM9 '
            + 'pairing implementation exists to close this.',
        ]),
        el('li', {}, [
          el('strong', { text: 'No constant-time property is claimed or tested. ' }),
          'This is ordinary JavaScript over BigInt. Nothing here is hardened against timing analysis '
            + 'and nothing here measures it.',
        ]),
        el('li', {}, [
          el('strong', { text: 'GB/T 41389-2022 has not been read. ' }),
          'It is reportedly where the hid = 1 / hid = 3 convention is actually pinned, which makes it '
            + 'the most load-bearing document for the hid question in step 5. It is cited as unread '
            + 'rather than summarised second-hand.',
        ]),
        el('li', {}, [
          el('strong', { text: 'ISO/IEC 14888-3:2018 clause 7.4\'s body is paywalled. ' }),
          'The mechanism is named "Chinese IBS" in the publicly readable front matter, which never '
            + 'uses the string "SM9". That the body matches GM/T 0044.2 step for step is not verified '
            + 'here.',
        ]),
        el('li', {}, [
          el('strong', { text: 'The hid 0x02 attributions were read, not inherited. ' }),
          'GmSSL, emmansun/gmsm and Bouncy Castle were each checked in source. Bouncy Castle declares ',
          el('code', { class: 'path', text: 'HID_EXCHANGE = (byte)0x02' }),
          ' in ',
          // A 90-character path with no break opportunity in it, which at 380px
          // pushed the whole document 351px wider than the viewport. `.path`
          // carries overflow-wrap: anywhere for exactly this.
          el('code', {
            class: 'path',
            text: 'core/src/main/java/org/bouncycastle/crypto/params/SM9EncMasterPrivateKeyParameters.java',
          }),
          ', and its own comment attributes the value to the Chinese edition of the GM/T 0044.5-2016 '
            + 'Annex B worked example, noting that the official English edition of the same annex chose '
            + '0x03. That last attribution is Bouncy Castle\'s claim about the two editions, quoted '
            + 'here, not this lab\'s finding.',
        ]),
        el('li', {}, [
          el('strong', { text: 'A round trip is not a conformance check, and this lab says so twice. ' }),
          'Step 2\'s two-state experiment and step 3\'s act (a) both demonstrate it live: extraction '
            + 'and verification agreeing on a wrong identity map is indistinguishable from both being '
            + 'right. Only the pinned annex intermediates catch it.',
        ]),
      ]),
      para(
        'Nothing on this page is production cryptography, and no key material leaves it or is stored '
          + 'anywhere — including the progress of the run itself, which lives only in memory and is '
          + 'gone on reload.',
      ),
    ],
    'lab-limits',
  );
}

const STEPS: StepSpec[] = [
  {
    id: 'sm3',
    short: 'SM3',
    action: 'run the SM3 layer against the standard\'s own vectors',
    unlocks: 'This step is locked until step 1 reproduces the SM3 layer. That is not ceremony: H1, H2 '
      + 'and the KDF are what every value downstream is computed from, so a lab that let you extract a '
      + 'key before checking them would be inviting you to trust arithmetic over bytes nobody had '
      + 'verified.',
    build: buildPane1,
  },
  {
    id: 'extract',
    short: 'Extract',
    action: 'extract an identity key, and watch the inversion',
    unlocks: 'Locked until step 1 reproduces the SM3 layer. H1 is the first line of the relation this '
      + 'step performs; checking it afterwards would be checking it too late.',
    build: buildPane2,
  },
  {
    id: 'protocols',
    short: 'Protocols',
    action: 'sign, exchange and encrypt against the annexes',
    unlocks: 'Locked until step 2 completes an extraction. That result unlocks the next lesson step; '
      + 'the reproducible Annex A–D exercises then derive their own fixed 2016 fixture identities and '
      + 'keys rather than consuming the learner\'s just-issued key.',
    build: buildPane3,
  },
  {
    id: 'kgc',
    short: 'KGC',
    action: 'see what the KGC can do with the same two lines',
    unlocks: 'Locked until step 3 reproduces Annex A. The two powers below are the same verifier and '
      + 'the same decryption accepting the KGC\'s work, and they mean nothing until you have seen that '
      + 'verifier accept a genuine signature first.',
    build: buildPane4,
  },
  {
    id: 'break',
    short: 'Break',
    action: 'recover a key from a reused nonce, and meet the divergence',
    unlocks: 'Locked until step 4 has shown both of the KGC\'s powers. This step is the only one that '
      + 'needs an implementation mistake rather than a design property, and the contrast is the point.',
    build: buildPane5,
  },
];

const host = document.getElementById('panes');
if (host === null) {
  throw new Error('main.ts: index.html is missing its #panes mount point');
}

host.appendChild(buildLab(STEPS, buildEvidenceLimits(), buildSecurityLevelNote()));

const challenge = document.getElementById('challenge');
if (challenge !== null) {
  // The Challenge panel is about 3,000px tall on a desktop and 5,000px on a phone, and the
  // geometry gate (e2e/geometry.spec.ts) holds the landing page to 5,000px and 8,000px. So the
  // panel is drawn when the reader comes within 600px of it, or at once for a Challenge or share
  // link, and never before. It is drawn only once, so a student's program is never thrown away.
  let mounted = false;
  let observer: IntersectionObserver | null = null;
  const mount = (): void => {
    if (mounted) return;
    mounted = true;
    observer?.disconnect();
    mountSm9ForgeChallenge(challenge);
  };

  // Earlier Challenge links in the Crypto Lab catalog used the two other names. The panel itself
  // reads a #share= link when it is drawn.
  const openChallengeLinks = (): void => {
    if (location.hash.startsWith('#share=')) {
      mount();
      return;
    }
    if (!['#challenge', '#student-adversary', '#attack-challenge'].includes(location.hash)) return;
    mount();
    history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
    challenge.scrollIntoView({ block: 'start' });
  };

  if (typeof IntersectionObserver === 'function') {
    observer = new IntersectionObserver((entries) => {
      if (entries.some((entry) => entry.isIntersecting)) mount();
    }, { rootMargin: '600px 0px' });
    // An observer reports only changes, so a reader who jumps past the Challenge (find in page, or a reload
    // that keeps the place) never brings it near the screen. Watching what follows it loads the panel for them too.
    for (const block of [challenge, ...document.querySelectorAll('#further-reading, .related-demos, .scripture-footer')]) observer.observe(block);
  } else {
    mount();
  }
  openChallengeLinks();
  window.addEventListener('hashchange', openChallengeLinks);
}
