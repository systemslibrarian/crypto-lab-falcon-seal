import { test, expect } from '@playwright/test';

test('combined sampler leakage note exposes the source and hardware scope', async ({ page }) => {
  await page.goto('./#joint-sampler-leakage');
  const note = page.locator('#joint-sampler-leakage');
  await expect(note).toBeVisible();
  for (const text of ['29 November 2026', 'Falcon-512 (n = 512)', 'five profiling keys', 'GPIO markers delimit each SamplerZ call', 'uninstrumented binary', '38 of 50', '200 signatures', 'four explored post-processing configurations', 'constant-time CLZ', 'does not reproduce the hardware experiment']) {
    await expect(note).toContainText(text);
  }
  await expect(note.locator('a')).toHaveAttribute('href', 'https://eprint.iacr.org/2026/2656');
});


test('key-expansion research keeps the target and experiment boundaries', async ({ page }) => {
  await page.goto('./#single-trace-expansion');
  const note = page.locator('#single-trace-expansion');
  await expect(note).toBeVisible();
  for (const text of ['29 November 2026', 'one target power trace', 'PQClean Falcon-512 sign_dyn', 'ARM Cortex-M4', '-O0, -Os and -O3', 'profiled attack', 'controlled clone', 'attacker-chosen keys and inputs', 'offline training traces', '53 of 100', 'ten target traces', 'physical power observation', 'not establish a mathematical break', 'does not reproduce', 'accepted to TCHES 2027']) {
    await expect(note).toContainText(text);
  }
  await expect(note.locator('a')).toHaveAttribute('href', 'https://eprint.iacr.org/2025/2159');
});

test('proof and FFO notes preserve their source boundaries', async ({ page }) => {
  await page.goto('./#falcon-proof-scope');
  const proof = page.locator('#falcon-proof-scope');
  for (const text of ['legacy Falcon', 'modified Falcon+', 'multi-target R-ISIS', 'R-SPISIS', '113 bits', '119 bits', '256 bits', 'conditional proof bounds']) {
    await expect(proof).toContainText(text);
  }
  await expect(proof.locator('a')).toHaveAttribute('href', 'https://eprint.iacr.org/2024/1769');

  const ffo = page.locator('#ffo-boundary');
  for (const text of ['unit-cost real arithmetic', 'does not study floating-point approximation or numerical stability', 'does not by itself prove', 'precision budget', 'constant-time behavior', 'side-channel resistance']) {
    await expect(ffo).toContainText(text);
  }
  const comparison = page.locator('#panel-4 p.warning').filter({ hasText: 'Implementation complexity:' });
  await expect(comparison).toContainText('SLH-DSA uses hashing and a hypertree');
  await expect(comparison).toContainText('Each implementation needs its own timing assessment.');
});

test('FALCON-PARE distinguishes profiling from the target trace', async ({ page }) => {
  await page.goto('./#falcon-pare-research');
  const note = page.locator('#falcon-pare-research');
  await expect(note).toBeVisible();
  for (const text of ['13 November 2026', 'preprint', 'controlled clone', '40 profiling traces at -O0', '120 at -O3', 'one target power trace', 'full valid coefficient range', 'rare but valid coefficients', 'not a mathematical break', 'does not reproduce']) {
    await expect(note).toContainText(text);
  }
  await expect(note.locator('a')).toHaveAttribute('href', 'https://eprint.iacr.org/2026/2888');
});
