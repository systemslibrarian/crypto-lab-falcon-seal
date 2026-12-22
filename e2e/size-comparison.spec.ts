import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the size quiz distinguishes retries from the signature encoding', async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem('falcon-seal-quiz-v1', JSON.stringify({
    q1: { chosenIdx: 1, correct: true },
    q2: { chosenIdx: 1, correct: true }
  })));
  await page.goto('./#panel-1');
  const quiz = page.locator('[data-quiz-id="signature-size"]');
  await expect(page.locator('#quiz-score')).toContainText('Quiz score: 1/5');
  await expect(quiz).toContainText('What explains the signature sizes compared in Panel 4?');
  await quiz.getByRole('button', { name: 'The constructions, parameter choices and encodings all matter.' }).press('Enter');
  const feedback = quiz.locator('[data-quiz-feedback]');
  await expect(feedback).toContainText('Correct.');
  await expect(feedback).toContainText('Both signers can reject a candidate and retry.');
  await expect(feedback).toContainText('Falcon-512 targets category 1 and ML-DSA-44 targets category 2.');
  await expect(page.locator('#quiz-score')).toContainText('Quiz score: 2/5');
  const result = await new AxeBuilder({ page }).include('[data-quiz-id="signature-size"]').analyze();
  expect(result.violations).toEqual([]);
});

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

test('the size ratio uses exact UTF-8 bytes and identifies the padded Falcon sizes', async ({ page }) => {
  await page.goto('./#panel-4');
  const message = page.getByRole('textbox', { name: 'Message to sign', exact: true });
  const row = page.locator('#vsize-block .vsize-row').filter({ hasText: 'Falcon-512' });
  await message.fill('é📚');
  await expect(row.locator('.vsize-label')).toHaveText('6 B msg · 666 B padded sig');
  await expect(page.locator('#vsize-block .vsize-row').filter({ hasText: 'Falcon-1024' }).locator('.vsize-label'))
    .toHaveText('6 B msg · 1280 B padded sig');
  await expect(row).toContainText('111.0× your message');
  await message.fill('');
  await expect(row).toContainText('0 B msg');
  await expect(row).toContainText('Ratio undefined for a zero-byte message');
  await expect(row.locator('.vsize-msg')).toHaveCSS('width', '0px');
});

test('comparison tables and bars label the exact padded Falcon signature lengths', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 800 });
  await page.goto('./#panel-4');
  const panel = page.locator('#panel-4');
  for (const [name, bytes] of [['Falcon-512', 666], ['Falcon-1024', 1280]] as const) {
    const row = panel.getByRole('row').filter({
      has: page.getByRole('rowheader', { name, exact: true })
    });
    await expect(row.getByRole('cell').nth(2)).toHaveText(`${bytes} padded†`);
    const bar = panel.locator('.bar-row').filter({ hasText: name });
    await expect(bar.locator('.bar-wrap')).toHaveText(`${bytes} B padded`);
  }
  await expect(panel.locator('.bar-row').filter({ hasText: 'ML-DSA-44' }).locator('.bar-wrap'))
    .toHaveText('2420 B');
  await expect(panel.getByText('Raw compressed signatures are a distribution', { exact: false }).first())
    .toBeVisible();
  const results = await new AxeBuilder({ page }).include('#panel-4').analyze();
  expect(results.violations).toEqual([]);
});
