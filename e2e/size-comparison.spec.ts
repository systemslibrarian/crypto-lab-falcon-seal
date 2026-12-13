import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('benchmarks identify the measured implementation and omit unsourced timings', async ({ page }) => {
  await page.goto('./#panel-4');
  const comparison = page.locator('#panel-4');
  await expect(comparison.getByRole('link', { name: 'Falcon v1.2 §4.5' })).toHaveAttribute('href', 'https://falcon-sign.info/falcon.pdf#page=61');
  await expect(comparison).toContainText('A dash means no timing is reported for that scheme');
  const benchmark = (name: string) => comparison.getByRole('row').filter({
    has: page.getByRole('rowheader', { name, exact: true })
  });
  await expect(benchmark('Falcon-512').getByRole('cell').nth(4)).toHaveText('0.17');
  await expect(benchmark('Falcon-1024').getByRole('cell').nth(5)).toHaveText('0.073');
  for (const name of ['ML-DSA-44', 'ML-DSA-87', 'SLH-DSA-128s', 'SLH-DSA-256s']) {
    const cells = benchmark(name).getByRole('cell');
    for (const index of [3, 4, 5]) await expect(cells.nth(index)).toHaveText('—');
  }
  const results = await new AxeBuilder({ page }).include('#panel-4').analyze();
  expect(results.violations).toEqual([]);
});

test('the size ratio uses exact UTF-8 bytes and an empty message has no ratio', async ({ page }) => {
  await page.goto('./#panel-4');
  const message = page.getByRole('textbox', { name: 'Message to sign', exact: true });
  const row = page.locator('#vsize-block .vsize-row').filter({ hasText: 'Falcon-512' });
  await message.fill('é📚');
  await expect(row).toContainText('6 B msg');
  await expect(row).toContainText('111.0× your message');
  await message.fill('');
  await expect(row).toContainText('0 B msg');
  await expect(row).toContainText('Ratio undefined for a zero-byte message');
  await expect(row.locator('.vsize-msg')).toHaveCSS('width', '0px');
});
