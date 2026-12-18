import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('the playground and its missing-signature message identify the classroom model', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 840 });
  await page.goto('./#panel-3');
  const panel = page.locator('#panel-3');
  await expect(panel).toContainText('Its results apply to the classroom model');
  await expect(panel).toContainText('Panel 6 runs genuine Falcon-1024 verification');
  await expect(panel).toContainText('is at most the rejection bound');
  await panel.locator('#flip-btn').press('Enter');
  const status = panel.locator('#forge-info');
  await expect(status).toContainText('Create a classroom signature in Panel 3');
  await expect(status).toHaveAttribute('aria-live', 'polite');
  const axe = await new AxeBuilder({ page }).include('#forge-info')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations).toEqual([]);
});

test('the latest Falcon message check owns the visible verdict', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 840 });
  await page.goto('.');
  await page.locator('#keygen-btn').click();
  await expect(page.locator('#key-info')).toContainText('keypair ready');
  await page.locator('#message-input').fill('Classroom café');
  await page.locator('#sign-btn').click();
  await expect(page.locator('#sign-info')).toContainText('published sig size');
  const output = page.locator('#verify-info');
  const verify = page.locator('#verify-btn');
  await verify.click();
  await expect(output).toContainText('Verified');

  await page.evaluate(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    let release = () => {};
    const paused = new Promise<void>((resolve) => { release = resolve; });
    const marker = document.createElement('button');
    marker.id = 'finish-first-check';
    marker.addEventListener('click', release, { once: true });
    crypto.subtle.digest = async (...args) => {
      crypto.subtle.digest = digest;
      document.body.append(marker);
      await paused;
      return digest(...args);
    };
  });

  await verify.click();
  await expect(page.locator('#finish-first-check')).toBeAttached();
  await expect.soft(output).toContainText('Checking the original message', { timeout: 750 });
  await expect.soft(output.locator('.ok-badge')).toHaveCount(0, { timeout: 750 });
  await page.locator('#tamper-btn').click();
  await expect(output).toContainText('Rejected');

  await page.locator('#finish-first-check').evaluate((marker: HTMLElement) => {
    marker.click();
    marker.remove();
  });
  await page.evaluate(async () => {
    await crypto.subtle.digest('SHA-256', Uint8Array.of(42));
    await new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve())));
  });
  await expect.soft(output).toContainText('Rejected');
  await expect.soft(output).toContainText('Changed message check');
  const axe = await new AxeBuilder({ page }).include('#verify-info')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations.map(({ id }) => id)).toEqual([]);
});

test('Falcon share links reopen the exact classroom text', async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: async (value: string) => { document.body.dataset.copied = value; } },
    });
  });
  await page.goto('.');
  const message = page.locator('#message-input');
  for (const text of ['\uFEFFé🔏', '\nline two', 'a'.repeat(2000) + '🔏', '']) {
    await message.fill(text);
    await page.locator('#share-btn').click();
    await expect(page.locator('body')).toHaveAttribute('data-copied', /#m=/);
    const link = (await page.locator('body').getAttribute('data-copied'))!;
    await page.goto(link);
    await page.reload();
    expect.soft(await message.inputValue()).toBe(text);
  }
});

test('Falcon copy controls report a refused clipboard and keep stable labels', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 840 });
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: async () => { throw new DOMException('Denied', 'NotAllowedError'); } },
    });
    document.execCommand = () => false;
  });
  await page.goto('.');
  const status = page.locator('#copy-info');
  const share = page.locator('#share-btn');
  await share.press('Enter');
  await expect(share).toBeFocused();
  await expect(share).toHaveText('Copy share link');
  await expect(status).toContainText('Share link was not copied.');
  await expect(status).toHaveAttribute('role', 'status');

  await page.locator('#keygen-btn').click();
  await expect(page.locator('#key-info')).toContainText('keypair ready');
  await page.locator('#sign-btn').click();
  await expect(page.locator('#sign-info')).toContainText(/published sig size/i);
  const copy = page.locator('#copy-btn');
  await copy.press('Enter');
  await expect(copy).toBeFocused();
  await expect(copy).toHaveText('Copy as JSON');
  await expect(status).toContainText('Signature JSON was not copied.');
  await expect(page.locator('#panel-3')).toContainText('Both copy options include the message text.');
  await page.evaluate(() => { document.execCommand = () => true; });
  await share.press('Enter');
  await expect(status).toContainText('Share link copied.');
  const axe = await new AxeBuilder({ page })
    .include('#copy-info').include('#copy-btn').include('#share-btn')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations.map(({ id }) => id)).toEqual([]);
});

test('Falcon announces an earlier copied link after the signing panel is rebuilt', async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'clipboard', {
      value: {
        writeText: async (value: string) => {
          const body = document.body;
          body.dataset.copyAttempts = String(Number(body.dataset.copyAttempts || 0) + 1);
          body.dataset.classroomLink = value;
          await new Promise<void>(resolve =>
            window.addEventListener('finish-classroom-copy', () => resolve(), { once: true }));
        }
      }
    });
  });
  await page.goto('./#panel-3');
  const message = page.locator('#message-input');
  const share = page.locator('#share-btn');
  const status = page.locator('#copy-info');
  await message.fill('Earlier classroom message');
  await share.press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-copy-attempts', '1');
  await message.fill('Current classroom message');
  await page.locator('input[name="paramset"][value="Falcon-1024"]').check();
  await expect(share).toHaveAttribute('aria-disabled', 'true');
  await share.press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-copy-attempts', '1');
  await page.evaluate(() => window.dispatchEvent(new Event('finish-classroom-copy')));
  await expect(status).toContainText('Share link for an earlier message copied.');
  await expect(status).toHaveAttribute('role', 'status');
  await expect(share).toBeEnabled();
});

test('message-only change rejects the digest and keeps the illustrative norm', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 840 });
  await page.goto('.');
  const panel = page.locator('#panel-3');
  await expect(panel.getByRole('heading', { name: /Illustrative Signing and Verification/ })).toBeVisible();
  await expect(panel).toContainText('the norm stays the same');
  await expect(panel.getByRole('link', { name: 'Falcon v1.2 §3.10' }))
    .toHaveAttribute('href', 'https://falcon-sign.info/falcon.pdf#page=45');
  await page.locator('#keygen-btn').press('Enter');
  await expect(page.locator('#key-info')).toContainText('keypair ready');
  await page.locator('#message-input').fill('Library seminar CAFÉ');
  await page.locator('#sign-btn').press('Enter');
  await expect(page.locator('#sign-info')).toContainText('published sig size');

  const verdict = page.locator('#verify-info');
  const norm = verdict.locator('.verify-row').filter({ hasText: 'Norm check:' });
  const digest = verdict.locator('.verify-row').filter({ hasText: 'Recompute check:' });
  await page.locator('#verify-btn').press('Enter');
  await expect(verdict).toContainText('Verified');
  await expect(norm).toHaveText(/yes$/);
  await expect(digest).toHaveText(/yes$/);
  const originalNorm = await norm.innerText();

  await page.locator('#tamper-btn').press('Enter');
  await expect(verdict).toContainText('Rejected');
  await expect(digest).toHaveText(/no$/);
  expect(await norm.innerText()).toBe(originalNorm);
  await expect(verdict).toContainText('this test keeps the same signature vector');

  const { violations } = await new AxeBuilder({ page }).include('#panel-3')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});
