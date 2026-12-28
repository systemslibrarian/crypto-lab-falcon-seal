import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('attempt verdict stays readable throughout its entry', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 840 });
  await page.emulateMedia({ colorScheme: 'dark', reducedMotion: 'no-preference' });
  await page.goto('.');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  await page.locator('#keygen-btn').press('Enter');
  await page.locator('#message-input').fill('Library seminar');
  await page.locator('#sign-btn').press('Enter');

  const accepted = page.locator('.attempt-row.ok').last();
  await expect(accepted.locator('.attempt-verdict')).toContainText('accepted');
  const opacityDuringEntry = await accepted.evaluate((row) => {
    const [entry] = row.getAnimations();
    if (!entry?.effect) throw new Error('Missing attempt entrance animation');
    entry.pause();
    const delay = entry.effect.getTiming().delay;
    const opacities = [0, 140, 280].map((elapsed) => {
      entry.currentTime = delay + elapsed;
      return getComputedStyle(row).opacity;
    });
    entry.currentTime = delay + 140;
    return opacities;
  });
  expect(opacityDuringEntry).toEqual(['1', '1', '1']);

  const scan = await new AxeBuilder({ page }).include('#attempts-info')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
