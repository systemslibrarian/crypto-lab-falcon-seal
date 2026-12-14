import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('keyboard exploration exposes coordinates, verdict and reference point', async ({ page }) => {
  await page.goto('./');
  const grid = page.locator('#lattice-svg');
  const result = page.locator('#lattice-viz [aria-live="polite"]');
  const liveNode = await result.elementHandle();
  await grid.focus();
  await grid.press('ArrowLeft');
  await expect(grid).toBeFocused();
  expect(await result.evaluate((current, original) => current === original, liveNode)).toBe(true);
  await expect(result).toContainText('Target (−4, 0).');
  await expect(result).toContainText('Rounded point (0, 0).');
  await expect(result).toContainText('Reference closest point (0, 0).');
  await expect(result).toContainText('squared distance 16');
  for (let i = 0; i < 5; i++) await grid.press('ArrowLeft');
  await expect(result).toContainText('Target (−24, 0).');
  await expect(result).toContainText('Reference closest point (−32, −4).');
  await expect(result).toContainText('squared distance 80');
  await page.getByRole('button', { name: 'Clear target' }).click();
  await expect(result).toContainText('Click or drag');
  await expect(result).not.toContainText('Reference closest point');
  const report = await new AxeBuilder({ page }).include('#panel-1')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(report.violations).toEqual([]);
});
