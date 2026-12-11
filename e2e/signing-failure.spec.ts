import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('an exhausted classroom sampler shows rejected attempts and withholds the signature', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  await page.locator('#keygen-btn').click();
  await expect(page.locator('#key-info')).toContainText('keypair ready');
  const sign = page.locator('#sign-btn');
  const status = page.locator('#sign-info');
  const verify = page.locator('#verify-btn');

  await sign.click();
  await expect(status).toContainText('published sig size');
  await verify.click();
  await expect(page.locator('#verify-info')).toContainText('Verified');

  await page.evaluate(() => {
    const random = crypto.getRandomValues.bind(crypto);
    let remaining = 32;
    crypto.getRandomValues = (array) => {
      if (array instanceof Uint32Array && array.length === 1024 && remaining > 0) {
        remaining--;
        array.fill(0);
        if (remaining === 0) crypto.getRandomValues = random;
        return array;
      }
      return random(array);
    };
  });
  await sign.click();
  await expect(status).toContainText('No candidate met the classroom norm bound in 32 attempts. No signature was issued. Try signing again.');
  await expect(status).toHaveClass(/\bwarn\b/);
  await expect(page.locator('#attempts-info .attempt-row.bad')).toHaveCount(32);
  await expect(page.locator('#attempts-info .attempt-row.ok')).toHaveCount(0);
  await expect(page.locator('#verify-info')).toBeEmpty();
  await verify.click();
  await expect(page.locator('#verify-info')).toContainText('sign before verifying');
  const scan = await new AxeBuilder({ page }).include('#sign-info').include('#verify-info')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await sign.click();
  await expect(status).toContainText('published sig size');
  await verify.click();
  await expect(page.locator('#verify-info')).toContainText('Verified');
});

test('temporary signing and key-generation failures announce a retry', async ({ page }) => {
  await page.goto('.');
  const errors: Error[] = [];
  page.on('pageerror', error => errors.push(error));
  const keygen = page.locator('#keygen-btn');
  const sign = page.locator('#sign-btn');
  await keygen.click();
  await expect(page.locator('#key-info')).toContainText('keypair ready');

  await page.evaluate(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    crypto.subtle.digest = async () => {
      crypto.subtle.digest = digest;
      throw new Error('Classroom signer unavailable');
    };
  });
  await sign.click();
  await expect(page.locator('#sign-info')).toContainText('Signing could not finish. No signature was issued. Try signing again.');
  await expect(page.locator('#sign-info')).toHaveClass(/\bbad\b/);
  await expect(sign).toBeEnabled();
  await sign.click();
  await expect(page.locator('#sign-info')).toContainText('published sig size');

  await page.evaluate(() => {
    const random = crypto.getRandomValues.bind(crypto);
    crypto.getRandomValues = () => {
      crypto.getRandomValues = random;
      throw new Error('Classroom random source unavailable');
    };
  });
  await keygen.click();
  await expect(page.locator('#key-info')).toContainText('Key generation could not finish. Try generating a keypair again.');
  await expect(page.locator('#sign-info')).toBeEmpty();
  await expect(keygen).toBeEnabled();
  await keygen.click();
  await expect(page.locator('#key-info')).toContainText('keypair ready');
  expect(errors).toEqual([]);
});

test('keyboard signing keeps focus and rejects a second submit while pending', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  await page.locator('#keygen-btn').press('Enter');
  await expect(page.locator('#key-info')).toContainText('keypair ready');

  await page.evaluate(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    crypto.subtle.digest = async (algorithm, data) => {
      const calls = Number(document.body.dataset.signingDigestCalls ?? 0) + 1;
      document.body.dataset.signingDigestCalls = String(calls);
      if (calls === 1) {
        await new Promise<void>((resolve) => {
          document.addEventListener('finish-signing-digest', () => resolve(), { once: true });
        });
        throw new Error('Classroom signer unavailable');
      }
      return digest(algorithm, data);
    };
  });
  const sign = page.locator('#sign-btn');
  const status = page.locator('#sign-info');
  await sign.press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-signing-digest-calls', '1');
  await expect(status).toContainText('Signing with illustrative Falcon');
  await expect(sign).toBeFocused();
  await expect(sign).toHaveAttribute('aria-busy', 'true');
  await page.keyboard.press('Space');
  await page.locator('#sign-form').evaluate(form => (form as HTMLFormElement).requestSubmit());
  await expect(page.locator('body')).toHaveAttribute('data-signing-digest-calls', '1');
  await expect(page.locator('#verify-info')).toBeEmpty();
  await page.evaluate(() => document.dispatchEvent(new Event('finish-signing-digest')));
  await expect(status).toContainText('No signature was issued. Try signing again.');
  await expect(sign).toBeFocused();
  await expect(sign).toBeEnabled();
  await page.keyboard.press('Enter');
  await expect(status).toContainText('published sig size');
  await expect(sign).toBeFocused();
  await page.locator('#verify-btn').press('Enter');
  await expect(page.locator('#verify-info')).toContainText('Verified');
  const scan = await new AxeBuilder({ page }).include('#sign-form')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
