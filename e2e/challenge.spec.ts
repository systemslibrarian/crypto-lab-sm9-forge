import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const program = (path: string): string =>
  readFileSync(new URL(`../python/${path}`, import.meta.url), 'utf8');

/* ---------- This lab ---------- */

const LAB = {
  kind: 'Forge',
  level: 'Advanced',
  kit: 'sm9-forge-python-kit.zip',
  reading: '#further-reading',
  readingItems: 2,
  define: 'def forge(oracle) -> tuple[bytes, bytes]:',
  /** Programs that break a rule of the game, and words the error must contain. */
  misuse: [
    { body: 'return oracle.info("please")["target"], bytes(97)', says: /nothing between the parentheses/ },
    { body: 'return oracle.g1_add(oracle.info()["signature_1"][32:]), bytes(97)', says: /g1_add\(P, Q\) with exactly two values/ },
    { body: 'return oracle.g1_mul(bytes(32), oracle.info()["signature_1"][32:]), bytes(97)', says: /must be a number from 1 to N − 1/ },
    { body: 'return oracle.compute_h("text", bytes(31) + b"\\x01"), bytes(97)', says: /must be bytes, not text/ },
    { body: 'return [oracle.info() for _ in range(17)][0]["target"], bytes(97)', says: /at most 16 calls/ },
    { body: 'return oracle.info()["target"], oracle.info()["signature_1"][:96]', says: /exactly 97 bytes.*Yours has 96 bytes/ },
    { body: 'return oracle.info()["signature_1"], oracle.info()["target"]', says: /exactly 97 bytes.*Yours has 48 bytes/ },
    { body: 'return "Grant", oracle.info()["signature_1"]', says: /must return tuple\[bytes, bytes\]/ },
    { body: 'return oracle.info()["target"]', says: /must return two bytes values: return message, signature/ },
    { body: 'return oracle.compute_h(oracle.info()["target"], 2 ** 300), bytes(97)', says: /too large to send/ },
  ],
};

const SOLUTION = program('solutions/reused_nonce.py');
const DIVISION = 'scalar(pow(h2 - h1, -1, N))';
if (!SOLUTION.includes(DIVISION)) throw new Error(`the control cannot be made: the solution no longer contains ${DIVISION}`);

/**
 * The control leaves out the division: it signs with S1 − S2 = [h2 − h1]ds_A as if it were ds_A.
 * Its S is then [(r − h)(h2 − h1)]ds_A, which the verifier accepts only if h2 − h1 = 1 mod N,
 * about 1 chance in 2^256, so it wins no game.
 */
const EXERCISES = [
  {
    id: 'sm9-reused-nonce',
    starter: program('starters/reused_nonce.py'),
    solution: SOLUTION,
    control: SOLUTION.replace(DIVISION, 'scalar(1)'),
    controlSays: 'The verifier refused this signature',
  },
];

/**
 * The second exercise is the lab's normal signer, with a new random nonce for every signature. Its
 * worked program is the first exercise's solution, unchanged. The point it computes is
 * [1 + (r1 − r2)/(h2 − h1)]ds_A, which is ds_A only when both nonces are equal, about 1 chance in N,
 * so the program wins none of 10 games. The shared loop below expects every listed solution to
 * win, so this exercise has its own test here.
 */
const NORMAL_SIGNER = { id: 'sm9-fresh-nonce', starter: EXERCISES[0]!.starter, program: SOLUTION };

test.describe('Python Challenge, second exercise', () => {
  test.describe.configure({ timeout: 180_000 });

  test(`${NORMAL_SIGNER.id}: the first solution wins no game against fresh nonces, and the panel says why`, async ({ page }) => {
    expect(EXERCISES[0]!.control).not.toBe(SOLUTION);
    await page.goto('./#challenge');
    await page.locator('#student-exercise').selectOption(NORMAL_SIGNER.id);
    await expect(page.locator('#student-code')).toHaveValue(NORMAL_SIGNER.starter);
    expect(await wins(page, NORMAL_SIGNER.starter)).toBe(0);
    expect(await wins(page, NORMAL_SIGNER.program)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('The verifier refused this signature');
    await expect(page.locator('#student-trial')).toContainText('This signer drew a new nonce for each signature');
    await expect(page.locator('#student-success')).toHaveText(/^0/);

    await page.locator('#student-worked summary').click();
    await expect(page.locator('#student-worked-code')).toHaveText(NORMAL_SIGNER.program);
    await expect(page.locator('#student-reference-values')).toHaveText('No fresh game is won: 0% success.');
  });
});

/** The lab draws its five steps from script, so a link must still land on the panel, and the steps must not disturb it. */
test('Challenge links land on the panel, and a program survives the lab’s own steps', async ({ page }) => {
  for (const name of ['#challenge', '#student-adversary', '#attack-challenge']) {
    await page.goto('about:blank');
    await page.goto(`./${name}`);
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#challenge h2').first()).toBeInViewport();
  }
  await page.locator('#student-code').fill('# my own program');
  await page.locator('[data-testid="p1-run-sm3"]').click();
  await expect(page.locator('[data-testid="rail-state-extract"]')).toContainText('ready');
  await page.locator('[data-testid="next-sm3"]').click();
  await page.locator('[data-testid="lab-view-full"]').check();
  await page.locator('[data-testid="lab-reset"]').click();
  await expect(page.locator('#challenge')).toBeVisible();
  await expect(page.locator('#student-code')).toHaveValue('# my own program');
});

/**
 * The page's Content-Security-Policy was loosened for the Python runner (test/csp.test.js pins it).
 * The students are told under the editor what changed, why, and what is still blocked.
 */
test('the panel tells students what the security policy now allows and what it still blocks', async ({ page }) => {
  await page.goto('./#challenge');
  const note = page.locator('#student-runtime-help + #student-security-note');
  await expect(note).toBeVisible();
  await expect(note).toContainText('was stricter before the Challenge');
  await expect(note).toContainText('WebAssembly, background workers and scripts that the page makes for itself while it runs');
  await expect(note).toContainText('so that your Python can run in this page');
  await expect(note).toContainText('A script written inside the page still runs only if the policy names it.');
  await expect(note).toContainText('It still blocks scripts, styles, images and data from every other site, and it still blocks eval(), which runs a piece of text as JavaScript code.');
  // The panel's table scroller carries this lab's .table-wrap name, which the accessibility gate checks.
  await expect(page.locator('#challenge .student-table-scroll.table-wrap[tabindex="0"][aria-label]')).toHaveCount(1);
  expect(await page.locator('meta[http-equiv="Content-Security-Policy"]').getAttribute('content')).toBe(
    "default-src 'none'; script-src 'self' 'sha256-SJM30eGz+7CFmvonsriFRY0Sbg3r5a6QNqk8k6+zer8=' "
      + "'sha256-Datxi5NAqam+vPFBbe3+koLfadq4qTAOnrroCDe1ANk=' 'wasm-unsafe-eval' blob:; style-src 'self'; img-src 'self' data:; "
      + "font-src 'self'; connect-src 'self'; worker-src 'self' blob:; base-uri 'none'; form-action 'none'",
  );
});

/* ---------- The same in every lab ---------- */

const FIRST = EXERCISES[0]!;
const RUNTIME = { timeout: 120_000 };

/** Start a run and wait for that run, not an earlier one, to finish. */
async function run(page: Page, source: string, trials = 10): Promise<string> {
  const state = page.locator('#student-state');
  const previous = await state.getAttribute('data-run-id');
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(state).not.toHaveAttribute('data-run-id', previous ?? '', RUNTIME);
  await expect(state).toHaveAttribute('data-state', /^(complete|error)$/, RUNTIME);
  return (await state.getAttribute('data-state'))!;
}

async function wins(page: Page, source: string, trials = 10): Promise<number> {
  const state = await run(page, source, trials);
  expect(state, await page.locator('#student-state').innerText()).toBe('complete');
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

async function expectError(page: Page, source: string, says: string | RegExp): Promise<void> {
  expect(await run(page, source)).toBe('error');
  await expect(page.locator('#student-state')).toContainText(says);
  await expect(page.locator('#student-wins')).toHaveText('0');
}

test.describe('Python Challenge', () => {
  test.describe.configure({ timeout: 180_000 });

  test('the panel has the shared layout and loads no Python before the first run', async ({ page }) => {
    const runtimeRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) runtimeRequests.push(request.url());
    });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await page.locator('.challenge-callout a').click();
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    await expect(page.locator('#challenge h2').first()).toBeInViewport();
    await expect(page.locator('.challenge-kind')).toHaveText(LAB.kind);
    await expect(page.locator('.challenge-level')).toHaveText(LAB.level);
    // The panel stands after every exhibit and before the page's footer and its reading list.
    expect(await page.evaluate((reading) => {
      const panel = document.querySelector('#challenge')!;
      const before = (selector: string) =>
        Boolean(panel.compareDocumentPosition(document.querySelector(selector)!) & Node.DOCUMENT_POSITION_FOLLOWING);
      return { count: document.querySelectorAll('#challenge').length, footer: before('footer'), reading: before(reading) };
    }, LAB.reading)).toEqual({ count: 1, footer: true, reading: true });
    // The reading list keeps every entry that it had. Later additions are welcome.
    expect(await page.locator(`${LAB.reading} li`).count()).toBeGreaterThanOrEqual(LAB.readingItems);
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.28.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    expect(
      await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
        nodes.map((node) => (node as HTMLElement).dataset.challengePart),
      ),
    ).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);

    for (const exercise of EXERCISES) {
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      await expect(page.locator('#student-code')).toHaveValue(exercise.starter);
      expect(exercise.starter).toContain(LAB.define);
    }
    const kit = page.locator('#student-python-kit a');
    await expect(kit).toHaveAttribute('href', LAB.kit);
    const file = await page.request.get(new URL(LAB.kit, page.url()).href);
    expect(file.status()).toBe(200);
    expect((await file.body()).subarray(0, 2).toString()).toBe('PK');
    expect(runtimeRequests).toEqual([]);
  });

  test('earlier Challenge links open the same panel', async ({ page }) => {
    for (const anchor of ['student-adversary', 'attack-challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#challenge h2').first()).toBeInViewport();
    }
    await page.evaluate(() => { location.hash = '#attack-challenge'; });
    await expect(page).toHaveURL(/#challenge$/);
  });

  for (const exercise of EXERCISES) {
    test(`${exercise.id}: the solution wins every game, the starter and the control win none`, async ({ page }) => {
      await page.goto('./#challenge');
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      expect(await wins(page, exercise.starter)).toBe(0);
      expect(await wins(page, exercise.control)).toBe(0);
      await expect(page.locator('#student-trial')).toContainText(exercise.controlSays);
      expect(await wins(page, exercise.solution)).toBe(10);
      await expect(page.locator('#student-success')).toHaveText(/100/);

      // The solution on the page is the program that was just measured.
      await page.locator('#student-worked summary').click();
      await expect(page.locator('#student-worked-code')).toHaveText(exercise.solution);
      await page.locator('#student-load-worked').click();
      await expect(page.locator('#student-code')).toHaveValue(exercise.solution);
    });
  }

  test('a result stays until the program really changes, and every run is new', async ({ page }) => {
    await page.goto('./#challenge');
    const state = page.locator('#student-state');
    expect(await wins(page, FIRST.solution)).toBe(10);
    const first = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(state).toHaveAttribute('data-state', 'complete');
    await expect(state).toHaveAttribute('data-run-id', first);

    await page.locator('#student-code').fill(`${FIRST.solution}\n# a real change\n`);
    await expect(state).toHaveAttribute('data-state', 'retired');
    await expect(state).toContainText('Run again');

    await page.locator('#student-run').click();
    await expect(state).not.toHaveAttribute('data-run-id', first);
    const second = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-run').dispatchEvent('click');
    await expect(state).toHaveAttribute('data-state', 'complete', RUNTIME);
    await expect(state).toHaveAttribute('data-run-id', second);
  });

  test('breaking a rule of the game is an error, never a win, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    for (const { body, says } of LAB.misuse) {
      await expectError(page, `${LAB.define}\n    ${body}\n`, says);
    }
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('exceptions, missing answers and endless loops are named, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    await expectError(page, `${LAB.define}\n    raise RuntimeError("student marker")\n`, 'student marker');
    await expectError(page, `${LAB.define}\n    pass\n`, 'finished without returning anything');
    await expectError(page, `${LAB.define}\n    while True:\n        pass\n`, 'exceeded its 4000 ms time limit');
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('when Python cannot load, the page says so and still offers the kit', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.abort());
    await page.goto('./#challenge');
    await expectError(page, FIRST.solution, 'Python could not be loaded');
    await expect(page.locator('#student-python-kit a')).toBeVisible();
  });

  test('shared links carry the program without running it, and bad links are refused', async ({ page, context }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(FIRST.control);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').evaluate((node) =>
      (node as HTMLInputElement).value || (node as HTMLAnchorElement).href || node.textContent || '',
    );
    expect(link).toContain('#share=');

    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\n${FIRST.control}`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
    await expect(page.locator('#student-share-link')).toBeHidden();

    for (const [url, opened] of [[link, true], [`${page.url().split('#')[0]}#share=not-really-base64!!`, false]] as const) {
      const other = await context.newPage();
      const requested: string[] = [];
      other.on('request', (request) => requested.push(request.url()));
      await other.goto(url);
      if (opened) await expect(other.locator('#student-code')).toHaveValue(FIRST.control);
      else await expect(other.locator('#student-share-status')).toContainText('damaged');
      await expect(other.locator('#student-completed')).toHaveText('0');
      expect(requested.some((request) => request.includes('/pyodide/'))).toBe(false);
      await other.close();
    }
  });

  for (const [name, width] of [['desktop', 1280], ['phone', 380], ['small phone', 320]] as const) {
    test(`the finished panel passes axe and fits a ${name} screen`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.goto('./#challenge');
      expect(await wins(page, FIRST.solution)).toBe(10);
      await page.locator('#student-worked summary').click();
      const results = await new AxeBuilder({ page }).include('#challenge').include(LAB.reading).analyze();
      expect(results.violations).toEqual([]);
      const tooWide = await page.locator(`#challenge, ${LAB.reading}`).evaluateAll((nodes) =>
        nodes.filter((node) => node.scrollWidth > node.clientWidth + 1).map((node) => node.id),
      );
      expect(tooWide).toEqual([]);
      expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
    });
  }
});

test('a reader who lands below the Challenge still gets its panel', async ({ page }) => {
  // On a phone the reading list alone is taller than the screen, so the end of the page is well past the
  // Challenge. An observer reports only changes, so one that watched the Challenge alone stayed silent here.
  await page.setViewportSize({ width: 390, height: 600 });
  await page.goto('.');
  await expect(page.locator('.scripture-footer')).toBeAttached();
  await page.waitForLoadState('networkidle');
  await expect(page.locator('#student-code')).toHaveCount(0);
  const below = await page.evaluate(() => {
    document.querySelector('.scripture-footer')!.scrollIntoView({ block: 'end', behavior: 'instant' });
    return -document.querySelector('#challenge')!.getBoundingClientRect().bottom;
  });
  expect(below, 'the jump lands farther below the Challenge than its loading margin').toBeGreaterThan(600);
  await expect(page.locator('#student-code')).toHaveCount(1, { timeout: 60_000 });
});
