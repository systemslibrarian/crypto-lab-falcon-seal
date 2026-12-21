import { test, expect } from '@playwright/test';
import { expectFurtherReading } from './reading-check';

for (const width of [1280, 390, 320]) {
  test(`bibliography is visible and fits at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('./');
    await expectFurtherReading(page);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  });
}
