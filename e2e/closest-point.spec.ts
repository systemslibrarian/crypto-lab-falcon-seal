import { expect, test } from '@playwright/test';

test('coordinate rounding distinguishes a near miss from an exact distance tie', async ({ page }) => {
  await page.goto('./');
  const grid = page.locator('#lattice-svg');
  await expect(grid).toBeVisible();
  const place = async (x: number, y: number) => {
    const box = (await grid.boundingBox())!;
    await grid.dispatchEvent('pointerdown', {
      clientX: box.x + (150 + x) * box.width / 300,
      clientY: box.y + (150 - y) * box.height / 300,
    });
  };
  await place(6, 16);
  await expect(page.locator('.babai-snap')).toHaveClass(/miss/);
  await expect(page.locator('#lattice-viz')).toContainText('its squared distance is 296, and the enumerated minimum (dashed ring) is 292');
  await place(-2, 15);
  await expect(page.locator('.babai-snap')).toHaveClass(/hit/);
  await expect(page.locator('#lattice-viz')).toContainText('reached a closest lattice point');
});
