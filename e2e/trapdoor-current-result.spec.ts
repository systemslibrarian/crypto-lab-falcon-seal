import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import { createHash } from 'node:crypto';

test.beforeEach(async ({ page }) => {
  await page.goto('.');
  await page.locator('#message-input').fill('Classroom example A');
  await page.locator('#td-keygen').click();
  await expect(page.locator('#td-key')).toContainText('Key generated');
});

test('an edit or replacement key clears a completed toy signing verdict', async ({ page }) => {
  const message = page.locator('#message-input');
  const sign = page.locator('#td-sign');
  const result = page.locator('#td-sign-out');

  await sign.click();
  await expect(result.getByRole('row', { name: /Overall.*VALID/ })).toBeVisible();
  await message.fill('Classroom example B');
  await expect(result).toBeEmpty();
  await expect(page.locator('#td-compare')).toBeEmpty();

  await sign.click();
  await expect(result.getByRole('table', { name: /Signing “Classroom example B”/ })).toBeVisible();
  await expect(result.getByRole('row', { name: /Overall.*VALID/ })).toBeVisible();
  const signature = result.getByRole('table', { name: 'The signature' });
  const h = JSON.parse(await page.locator('#td-key tr').filter({ hasText: 'h (public)' }).locator('td').innerText()) as number[];
  const s1 = JSON.parse(await signature.getByRole('row', { name: /^s₁/ }).locator('td').innerText()) as number[];
  const s2 = JSON.parse(await signature.getByRole('row', { name: /^s₂/ }).locator('td').innerText()) as number[];
  const nonce = await signature.getByRole('row', { name: /^nonce/ }).locator('td').innerText();
  const publicBytes = Buffer.alloc(2 * h.length);
  h.forEach((coefficient, i) => publicBytes.writeUInt16LE(coefficient, 2 * i));
  const hash = createHash('sha256')
    .update('Classroom example B')
    .update(Buffer.from(nonce, 'hex'))
    .update(publicBytes)
    .update(Buffer.from([0]))
    .digest();
  const q = 12289;
  const product = Array<number>(8).fill(0);
  h.forEach((coefficient, i) => {
    s2.forEach((value, j) => {
      product[(i + j) % 8] += (i + j < 8 ? 1 : -1) * coefficient * value;
    });
  });
  const challenge = product.map((value, i) => ((value + s1[i]) % q + q) % q);
  expect(challenge).toEqual(challenge.map((_, i) => hash.readUInt16BE(2 * i) % q));
  const norm = [...s1, ...s2].reduce((sum, coefficient) => sum + coefficient ** 2, 0);
  expect(norm).toBeLessThanOrEqual(40_000);
  await expect(signature.getByRole('row', { name: /^‖s‖²/ })).toContainText(norm.toLocaleString('en-US'));
  const scan = await new AxeBuilder({ page })
    .include('#panel-7')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(scan.violations).toEqual([]);

  await page.locator('#td-keygen').click();
  await expect(result).toBeEmpty();
});

test('a late toy signing result cannot overwrite the current message verdict', async ({ page }) => {
  const message = page.locator('#message-input');
  const sign = page.locator('#td-sign');
  const result = page.locator('#td-sign-out');
  await page.evaluate(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    let hold = true;
    crypto.subtle.digest = async (algorithm, data) => {
      if (!hold) return digest(algorithm, data);
      hold = false;
      const buffer = await digest(algorithm, data);
      await new Promise<void>((resolve) => {
        window.addEventListener('resume-classroom-digest', () => resolve(), { once: true });
        document.documentElement.dataset.classroomDigestHeld = 'true';
      });
      return buffer;
    };
  });
  await sign.click();
  await expect(page.locator('html')).toHaveAttribute('data-classroom-digest-held', 'true');
  await expect(result).toContainText('Running the check');
  await message.fill('Classroom example B');
  await expect(result).toBeEmpty();
  await sign.click();
  const current = result.getByRole('table', { name: /Signing “Classroom example B”/ });
  await expect(current).toBeVisible();
  await expect(result.getByRole('row', { name: /Overall.*VALID/ })).toBeVisible();

  await page.evaluate(async () => {
    window.dispatchEvent(new Event('resume-classroom-digest'));
    await new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve())));
  });
  await expect(result.getByRole('table', { name: /Signing “Classroom example A”/ }))
    .not.toBeVisible();
  await expect(current).toBeVisible();
});
