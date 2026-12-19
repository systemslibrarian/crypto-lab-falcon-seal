import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('the guided tour visits the toy trapdoor panel before finishing on the WASM panel', async ({ page }) => {
  await page.goto('./');
  await page.locator('#tour-btn').click();
  await expect(page.locator('.tour-card')).toBeVisible();

  // Walk every step, recording which panel each one highlights. The tour used
  // to end at Panel 6 with "That's the whole demo" while never visiting the
  // trapdoor mechanism in Panel 7 — the lab's central exhibit.
  const visited: string[] = [];
  for (;;) {
    await expect(page.locator('.tour-highlight')).toHaveCount(1);
    visited.push((await page.locator('.tour-highlight').getAttribute('id')) ?? '');
    const next = page.locator('.tour-card [data-tour="next"]');
    if ((await next.innerText()).includes('Finish')) break;
    await next.click();
  }

  expect(visited).toContain('panel-7');
  // The WASM panel is the finale, and the trapdoor mechanism comes before it.
  expect(visited[visited.length - 1]).toBe('panel-6');
  expect(visited.indexOf('panel-7')).toBeLessThan(visited.length - 1);

  await page.locator('.tour-card [data-tour="exit"]').click();
  await expect(page.locator('.tour-card')).toHaveCount(0);
});

test('full demo flow in a real browser, including the WASM panel', async ({ page }) => {
  await page.goto('./');
  await expect(page.locator('h1')).toHaveText('Falcon Seal');

  // Guided tour opens and closes.
  await page.locator('#tour-btn').click();
  await expect(page.locator('.tour-card')).toBeVisible();
  await expect(page.locator('.tour-progress')).toContainText('Step 1 of');
  await page.keyboard.press('Escape');
  await expect(page.locator('.tour-card')).toHaveCount(0);

  // Lattice playground: click places a target; the public basis misses more.
  await page.locator('#lattice-svg').click({ position: { x: 200, y: 100 } });
  await expect(page.locator('.target-x')).toBeVisible();
  await expect(page.locator('.babai-snap')).toBeVisible();
  await page.locator('input[name="lattice-basis"][value="public"]').check();
  await expect(page.locator('.basis-line.public').first()).toBeVisible();

  // Keyboard nudge keeps working across SVG re-renders.
  await page.locator('#lattice-svg').focus();
  await page.keyboard.press('ArrowRight');
  await page.keyboard.press('ArrowUp');
  await expect(page.locator('.target-x')).toBeVisible();

  // Keygen (real NTT inversion).
  await page.locator('#keygen-btn').click();
  await expect(page.locator('#key-info')).toContainText('keypair ready', { timeout: 60_000 });

  // Sign → rejection attempts + challenge strip render.
  await page.locator('#sign-btn').click();
  await expect(page.locator('#sign-info')).toContainText('published sig size', { timeout: 60_000 });
  await expect(page.locator('.attempts-block')).toBeVisible();
  await expect(page.locator('.c-strip')).toBeVisible();

  // Verify, then tamper.
  await page.locator('#verify-btn').click();
  await expect(page.locator('#verify-info')).toContainText('Verified');
  await page.locator('#tamper-btn').click();
  await expect(page.locator('#verify-info')).toContainText('Rejected');

  // Naive forgery fails; the "pro" forgery exposes the toy scheme by design.
  await page.locator('#forge-btn').click();
  await expect(page.locator('#forge-info')).toContainText('Rejected', { timeout: 30_000 });
  await page.locator('#forge-pro-btn').click();
  await expect(page.locator('#forge-info')).toContainText('It verified', { timeout: 30_000 });

  // Timing lab: histogram, then the attack flatlines against constant-time.
  await page.locator('#sample-btn').click();
  await expect(page.locator('.histo')).toBeVisible();
  await page.locator('#attack-btn').click();
  await expect(page.locator('#attack-viz')).toContainText('The model assigns timings independently of magnitude', { timeout: 60_000 });

  // ...and succeeds against the leaky sampler.
  await page.locator('input[name="sampler-mode"][value="leaky"]').check();
  await page.locator('#attack-btn').click();
  await expect(page.locator('#attack-viz')).toContainText('The model assigns magnitude-dependent timings', { timeout: 60_000 });

  // Quiz scoring persists.
  await page.locator('.quiz[data-quiz-id="signature-size"] .quiz-option[data-correct="true"]').click();
  await expect(page.locator('#quiz-score')).toContainText('Quiz score: 1/5');

  // Panel 6: the real Falcon-1024 reference implementation in WebAssembly.
  await page.locator('#real-falcon-btn').click();
  await expect(page.locator('#real-falcon-info')).toContainText('✅ valid', { timeout: 150_000 });
  await expect(page.locator('#real-falcon-info')).toContainText('rejected, as it must be');

  // Visual record.
  await page.screenshot({ path: 'test-results/screenshot-dark.png', fullPage: true });
});

test('the measured signature separates compressed bytes from the wrapper', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('./');
  const formatNote = page.locator('#panel-6 .small-note');
  await expect(formatNote).toContainText('variable-length, with a maximum of 1,330 bytes');
  await expect(formatNote).toContainText('wrapper returns 1,332 bytes');
  await expect(formatNote).toContainText('fixed 1,280-byte padded format is a separate encoding');
  await expect(page.getByRole('radio', { name: 'Constant-time timing model' })).toBeVisible();
  await page.locator('#message-input').fill('é🔏');
  const run = page.locator('#real-falcon-btn');
  await run.focus();
  await run.press('Enter');
  const output = page.locator('#real-falcon-info');
  await expect(output.getByTestId('signature-buffer-bytes')).toHaveText('1332 B', { timeout: 60_000 });
  const actual = Number.parseInt(await output.getByTestId('compressed-signature-bytes').innerText(), 10);
  expect(actual).toBeGreaterThan(0);
  expect(actual).toBeLessThanOrEqual(1330);
  await expect(output).toContainText('6-byte message');
  const { violations } = await new AxeBuilder({ page }).include('#panel-6')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
  await expect(output).toContainText('valid');
  await expect(run).toBeFocused();
  await expect(run).toBeEnabled();
  await expect(page.locator('#panel-2 table')).toContainText('1 280 padded');
  await expect(page.locator('#panel-1')).toContainText('Compressed signatures vary in size.');
  await page.locator('#message-input').fill('Different message');
  await expect(output).toBeEmpty();
});


test('Falcon published private key sizes describe the encoded key', async ({ page }) => {
  await page.goto('./');
  await expect(page.locator('#panel-2')).toContainText('Panel 6 performs that full key generation');
  await page.locator('#keygen-btn').click();
  const output = page.locator('#key-info');
  await expect(output).toContainText('encoded Falcon private key 1281 B');
  await expect(output).toContainText('stores f, g and F, with G reconstructed when needed');
  await expect(output).toContainText('(f, g) 2048 B');
});

test('shared classroom text matches the bytes signed by real Falcon', async ({ page }) => {
  const shared = '\r\nA\u0000é📚\rZ';
  const expected = '\nA\u0000é📚\nZ';
  await page.goto('./#m=' + Buffer.from(shared).toString('base64url'));
  const message = page.getByRole('textbox', { name: 'Message to sign', exact: true });
  const output = page.locator('#real-falcon-info');
  await expect(message).toHaveValue(expected);
  await expect(message).toHaveAccessibleDescription(/represents line breaks as LF/);
  await page.locator('#real-falcon-btn').press('Enter');
  await expect(output.getByText('✅ valid', { exact: true })).toBeVisible({ timeout: 60_000 });
  await expect(output.locator('caption')).toContainText(`${Buffer.byteLength(expected)}-byte message`);
  await expect(output.getByTestId('signature-buffer-bytes')).toHaveText('1332 B');

  await page.locator('input[name="paramset"][value="Falcon-1024"]').check();
  await expect(message).toHaveValue(expected);
  await expect(output).toBeEmpty();
});
