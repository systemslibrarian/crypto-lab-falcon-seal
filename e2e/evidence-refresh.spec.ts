import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('the sampler audit separates approximation, sampler and key-uniformity losses', async ({ page }) => {
  await page.goto('./#exact-signer-gap');
  const note = page.locator('#exact-signer-gap');
  await expect(note).toContainText('0.90 bits of approximation loss');
  await expect(note).toContainText('4.19 bits of sampler loss');
  await expect(note).toContainText('3.5 bits of public-key uniformity loss');
  await expect(note).toContainText('112.3 bits');
  await expect(note.getByRole('link', { name: /Garg/ })).toHaveAttribute('href', 'https://opencryptology.org/2026/3113.pdf');
});

test('repeat paste verification retires the previous verdict while it checks', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 840 });
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: async (value: string) => { document.body.dataset.classroomCopy = value; } },
    });
  });
  await page.goto('.');
  await page.locator('#keygen-btn').click();
  await expect(page.locator('#key-info')).toContainText('keypair ready');
  await page.locator('#message-input').fill('Classroom book 📚');
  await page.locator('#sign-btn').click();
  await expect(page.locator('#sign-info')).toContainText('published sig size');
  await page.locator('#copy-btn').click();
  await expect(page.locator('#copy-info')).toContainText('Signature JSON copied');
  const bundle = await page.locator('body').getAttribute('data-classroom-copy');
  expect(bundle).toBeTruthy();
  await page.locator('.paste-details summary').click();
  await page.locator('#paste-input').fill(bundle!);
  const verify = page.locator('#paste-verify-btn');
  const result = page.locator('#paste-info');
  await verify.click();
  await expect(result).toContainText('Both classroom checks passed');

  await page.evaluate(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    crypto.subtle.digest = async (...args) => {
      crypto.subtle.digest = digest;
      await new Promise<void>(resolve => {
        document.addEventListener('finish-paste-check', () => resolve(), { once: true });
        document.body.dataset.pasteCheck = 'paused';
      });
      return digest(...args);
    };
  });
  await verify.press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-paste-check', 'paused');
  await expect(result).toContainText('Checking the pasted classroom bundle…', { timeout: 1000 });
  await expect(result.locator('.ok-badge')).toHaveCount(0);
  await expect(verify).toBeFocused();
  await page.evaluate(() => document.dispatchEvent(new Event('finish-paste-check')));
  await expect(result).toContainText('Both classroom checks passed');
  const scan = await new AxeBuilder({ page }).include('#paste-info')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('the pasted JSON field reports input errors and clears them when edited', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 840 });
  await page.goto('.');
  await page.locator('.paste-details summary').press('Enter');
  const input = page.locator('#paste-input');
  const verify = page.locator('#paste-verify-btn');
  const result = page.locator('#paste-info');

  await verify.press('Enter');
  await expect(input).toBeFocused();
  await expect(input).toHaveAttribute('aria-invalid', 'true');
  await expect(input).toHaveAccessibleDescription(/Paste a signature JSON first/);

  await input.fill('{');
  await expect(input).not.toHaveAttribute('aria-invalid');
  await expect(result).toBeEmpty();
  await verify.press('Enter');
  await expect(input).toBeFocused();
  await expect(input).toHaveAccessibleDescription(/Not valid JSON/);

  await input.fill('null');
  await verify.press('Enter');
  await expect(result).toContainText('Paste a JSON object from “Copy as JSON”.');
  await expect(input).toHaveAttribute('aria-describedby', 'paste-guide paste-info');
  await expect(input).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('.paste-details')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
