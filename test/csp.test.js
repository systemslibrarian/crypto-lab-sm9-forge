/**
 * The Content-Security-Policy guard.
 *
 * THE POLICY CHANGED WITH THE STUDENT CHALLENGE. Until then this page shipped
 * `script-src 'self' 'sha256-...'`: only the bundle and the one theme pin whose hash
 * was declared could run, and this file recomputed that hash on every run. The
 * Challenge runs a student's Python inside the page. The shared runner starts it in a
 * sandboxed iframe whose document is inline, compiles Pyodide's WebAssembly and starts a
 * worker from a blob: URL. None of that runs under a hash-only script-src. The owner
 * chose to loosen the policy by exactly what the runner needs, and no further:
 *
 *   script-src 'self' 'sha256-<theme pin>' 'sha256-<runner frame>' 'wasm-unsafe-eval' blob:
 *   worker-src 'self' blob:
 *   connect-src 'self'          (unchanged: the page and Python may fetch only from this site)
 *
 * The runner's frame has one inline script, the same on every load, so its hash names it.
 * (Until 2026-12-29 that script changed with every load. No hash could name it, and the
 * policy had to allow 'unsafe-inline' instead.) Every other directive is the one the page
 * had before.
 *
 * So this file pins the WHOLE policy, directive by directive, recomputes both hashes, and
 * checks the four things the loosening must never grow into: a host other than this site,
 * 'unsafe-inline', 'unsafe-eval' (JavaScript eval), and a wildcard. The `'unsafe-eval'` check reads whole source
 * tokens, because the text 'unsafe-eval' is also inside 'wasm-unsafe-eval'.
 *
 * Adapted from crypto-lab-covert-channel-studio/test/csp.test.js.
 *
 * Node's built-in test runner, so it needs no dependency.
 * Run: node --test test/csp.test.js   (wired into `npm test`)
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const html = readFileSync(join(here, '..', 'index.html'), 'utf8');

function cspContent() {
  const m = html.match(/<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]*)"/i);
  assert.ok(m, 'index.html must carry a Content-Security-Policy meta tag');
  return m[1];
}

/**
 * Inline <script> elements only — those with a src attribute are governed by 'self'.
 *
 * The end tag is matched as `</script`, then anything but `>`, then `>`, because that
 * is what HTML accepts: whitespace before the `>` is legal (`</script >`), and so are
 * attributes, which an end tag ignores (`</script foo="bar">`). A pattern demanding the
 * bare `</script>` reads a file HTML does not: it finds no end tag, the whole match
 * fails, and that script leaves this list — so the theme-pin check below never reads
 * it, and the run comes back green having checked nothing. The hash check reads this
 * list too.
 * CodeQL js/bad-tag-filter named it here (alert 1, raised 2026-10-28).
 *
 * One limit stays, stated rather than fixed: `[^>]` stops at the first `>`, so a `>`
 * inside a quoted attribute value (`<script data-x="a>b">`) still ends the tag early.
 * index.html has none, and that shape fails LOUDLY rather than silently — the opening
 * tag truncates and the body picked up is the wrong string, so the theme-pin check
 * fails. The silent direction is the one closed above.
 */
function inlineScriptsIn(source) {
  const out = [];
  const re = /<script\b([^>]*)>([\s\S]*?)<\/script\b[^>]*>/gi;
  let m;
  while ((m = re.exec(source)) !== null) {
    if (/\bsrc\s*=/i.test(m[1])) continue;
    out.push(m[2]);
  }
  return out;
}

function inlineScripts() {
  return inlineScriptsIn(html);
}

// The scanner's own guard. Every case below is an end tag a browser treats as closing
// the script, so a scanner that misses one drops a real inline script from the
// theme-pin check below and reports clean. The first case is the ordinary form, kept as a control:
// a scanner that found nothing at all would fail it, so this test cannot pass by
// returning an empty list.
test('the inline-script scanner reads every end tag HTML accepts', () => {
  const cases = [
    ['control — the ordinary end tag', '<script>PIN</script>'],
    ['a space before the >', '<script>PIN</script >'],
    ['a newline before the >', '<script>PIN</script\n>'],
    ['a tab before the >', '<script>PIN</script\t>'],
    ['attributes, which an end tag ignores', '<script>PIN</script foo="bar">'],
    ['uppercase, and a space', '<SCRIPT>PIN</SCRIPT >'],
  ];
  for (const [label, markup] of cases) {
    assert.deepEqual(inlineScriptsIn(`<head>${markup}</head>`), ['PIN'], label);
  }

  // The src skip still holds — without it every bundle would be read as inline.
  assert.deepEqual(inlineScriptsIn('<script src="/assets/app.js"></script >'), []);
  // And a tag that merely starts with the word is not a script tag.
  assert.deepEqual(inlineScriptsIn('<scriptfoo>PIN</scriptfoo>'), []);
});

/** The policy as a map: directive name -> its source tokens, in order. */
function directives() {
  const map = new Map();
  for (const part of cspContent().split(';')) {
    const [name, ...sources] = part.trim().split(/\s+/).filter(Boolean);
    if (!name) continue;
    assert.ok(!map.has(name), `the directive ${name} appears twice`);
    map.set(name, sources);
  }
  return map;
}

const sha256 = (text) => `'sha256-${createHash('sha256').update(text, 'utf8').digest('base64')}'`;

/** The hash of the script in the runner's frame, read from the shared component this lab has pinned. */
function sandboxHash() {
  const source = readFileSync(join(here, '../node_modules/crypto-lab-hidden-bit/src/student/python/sandbox.ts'), 'utf8');
  const m = source.match(/PYTHON_SANDBOX_SCRIPT_HASH = '(sha256-[^']+)'/);
  assert.ok(m, 'the shared component must publish the hash of the script in its frame');
  return `'${m[1]}'`;
}

// The whole policy. Only script-src and worker-src differ from the policy this page had
// before the Challenge; every other line is the old one, unchanged.
test('the policy is exactly the old one plus what the Python runner needs', () => {
  assert.deepEqual(Object.fromEntries(directives()), {
    'default-src': ["'none'"],
    'script-src': ["'self'", ...inlineScripts().map(sha256), sandboxHash(), "'wasm-unsafe-eval'", 'blob:'],
    'style-src': ["'self'"],
    'img-src': ["'self'", 'data:'],
    'font-src': ["'self'"],
    'connect-src': ["'self'"],
    'worker-src': ["'self'", 'blob:'],
    'base-uri': ["'none'"],
    'form-action': ["'none'"],
  });
});

test('the permissions for the Python runner are present', () => {
  const policy = directives();
  const scriptSrc = policy.get('script-src') ?? [];
  for (const source of [sandboxHash(), "'wasm-unsafe-eval'", 'blob:']) {
    assert.ok(scriptSrc.includes(source), `script-src must allow ${source} for the Python runner`);
  }
  assert.deepEqual(policy.get('worker-src'), ["'self'", 'blob:']);
  assert.deepEqual(policy.get('connect-src'), ["'self'"], "connect-src must allow only 'self'");
});

test('script-src names exactly two scripts by hash: the theme pin and the script in the runner’s frame', () => {
  assert.equal(inlineScripts().length, 1, 'index.html must have one inline script, the theme pin');
  const named = (directives().get('script-src') ?? []).filter((source) => /^'(sha256|sha384|sha512|nonce)-/.test(source));
  assert.deepEqual(named, [sha256(inlineScripts()[0]), sandboxHash()]);
});

test("no other host, no wildcard, no 'unsafe-inline' and no 'unsafe-eval' in any directive", () => {
  const allowed = new Set([
    "'none'", "'self'", sha256(inlineScripts()[0]), sandboxHash(), "'wasm-unsafe-eval'", 'blob:', 'data:',
  ]);
  for (const [name, sources] of directives()) {
    for (const source of sources) {
      // Whole tokens: 'wasm-unsafe-eval' contains the text 'unsafe-eval' and is allowed.
      assert.notEqual(source, "'unsafe-eval'", `${name} allows JavaScript eval`);
      assert.notEqual(source, "'unsafe-inline'", `${name} allows any inline script or style`);
      assert.ok(!source.includes('*'), `${name} has a wildcard: ${source}`);
      assert.ok(allowed.has(source), `${name} allows a source this page does not need: ${source}`);
    }
  }
  // The guard's own control: the token check really tells the two apart.
  assert.notEqual("'wasm-unsafe-eval'", "'unsafe-eval'");
  assert.ok("'wasm-unsafe-eval'".includes('unsafe-eval'));
});

test('no inline event handlers anywhere', () => {
  const m = html.match(/<[^>]+\son[a-z]+\s*=/i);
  assert.equal(m, null, `inline event handler found: ${m && m[0]}`);
});

test('the theme pin is present, pins dark, and reads no stored preference', () => {
  const scripts = inlineScripts().join('\n');
  assert.match(scripts, /setAttribute\(\s*'data-theme'\s*,\s*'dark'\s*\)/);
  assert.match(scripts, /localStorage\.setItem\(\s*'theme'\s*,\s*'dark'\s*\)/);
  assert.doesNotMatch(scripts, /getItem|prefers-color-scheme|matchMedia/);
  assert.match(html, /<html[^>]*\sdata-theme="dark"/);
});
