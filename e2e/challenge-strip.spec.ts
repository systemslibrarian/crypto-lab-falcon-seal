import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

for (const n of [512, 1024]) {
  test(`the ${n}-coefficient challenge strip covers each index exactly once`, async ({ page }) => {
    await page.goto('.');
    await page.getByRole('radio', { name: new RegExp(`^Falcon-${n}`) }).check();
    await page.locator('#keygen-btn').click();
    await expect(page.locator('#key-info')).toContainText('keypair ready');
    await page.locator('#message-input').fill('Library exhibit 📚');
    await page.locator('#sign-btn').press('Enter');
    const result = page.locator('#challenge-info');
    const cells = result.locator('.c-cell');
    await expect(cells).toHaveCount(96);
    let nextIndex = 0;
    let nonzero = 0;
    for (const label of await cells.evaluateAll(items => items.map(item => item.getAttribute('title')))) {
      const parts = /^indices (\d+)–(\d+): \+(\d+) \/ −(\d+)$/.exec(label ?? '');
      expect(parts).not.toBeNull();
      const [first, last, positive, negative] = parts!.slice(1).map(Number);
      expect(first).toBe(nextIndex);
      expect(last).toBeGreaterThanOrEqual(first);
      expect(last).toBeLessThan(n);
      expect(positive + negative).toBeLessThanOrEqual(last - first + 1);
      nonzero += positive + negative;
      nextIndex = last + 1;
    }
    expect(nextIndex).toBe(n);
    expect(nonzero).toBe(40);
    await expect(result.getByRole('img')).toHaveAccessibleName(
      `Sparse challenge polynomial, ${n} coefficients in 96 groups, 40 nonzero`,
    );
    const scan = await new AxeBuilder({ page }).include('#challenge-info')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    expect(scan.violations).toEqual([]);
    await page.locator('#message-input').fill('A later classroom message');
    await expect(cells).toHaveCount(0);
  });
}
