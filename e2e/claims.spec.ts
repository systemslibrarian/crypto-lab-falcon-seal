import { expectFurtherReading } from './reading-check';
import { test, expect, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

/*
 * Research-note claims for the 8 December 2026 batch. Expected strings come
 * from the cited sources, not from this lab's wording:
 *   ePrint 2026/3095 (Billaud, Viandon, Cler): abstract and §5.1/§5.2/§6/§7 —
 *     STM32F446, pqm4 FN-DSA, invalid signatures accepted, physical access,
 *     same pattern in other FN-DSA implementations (c-fn-dsa and Go port),
 *     64-bit accumulator countermeasure.
 *   ePrint 2026/3113 (Garg): abstract — exact signer, "already approximates the
 *     one the proof analyzes", Qs = 2^64, 93 fractional bits, 4.19 bits;
 *     §1.2 — no attack is claimed.
 */
const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(here, '..');
const NOTE_IDS = ['falcon-punch-verify', 'exact-signer-gap'];
const EXACT_SIGNER_PDF = 'https://opencryptology.org/2026/3113.pdf';
const STANDARDIZED = /(FN-DSA|Falcon|ML-DSA|ML-KEM|AES|X25519|P-256|P-384)/;
const NEGATED = /\bnot (?:a |an )?(?:mathematical |general )?(?:break|broken)\b/gi;
const BREAK_WORDS = /\b(broken|break|breaks|insecure)\b/i;

/** Flags break/insecure wording within 80 characters of a standardized primitive. */
function breakWordingNearPrimitive(text: string): string[] {
  const cleaned = text.replace(NEGATED, 'NEGATED');
  const hits: string[] = [];
  for (const m of cleaned.matchAll(/\b(broken|break|breaks|insecure)\b/gi)) {
    const window = cleaned.slice(Math.max(0, m.index! - 80), m.index! + 80);
    if (STANDARDIZED.test(window)) hits.push(window);
  }
  return hits;
}

const normalise = (s: string) => s.replace(/\s+/g, ' ').trim();

async function noteText(page: Page, id: string) {
  await page.goto(`./#${id}`);
  const note = page.locator(`#${id}`);
  await expect(note).toBeVisible();
  return normalise(await note.innerText());
}

test.describe('Falcon Punch note (ePrint 2026/3095)', () => {
  const id = 'falcon-punch-verify';
  test('(a) source ID and official link', async ({ page }) => {
    const t = await noteText(page, id);
    expect(t).toContain('ePrint 2026/3095');
    expect(t).toContain('Billaud, Viandon and Cler');
    await expect(page.locator(`#${id} a`)).toHaveAttribute('href', 'https://eprint.iacr.org/2026/3095');
  });
  test('(b) date and classification', async ({ page }) => {
    const t = await noteText(page, id);
    expect(t).toContain('8 December 2026');
    expect(t).toContain('preprint · demonstrated under a physical fault model');
  });
  test('(c) scope caveats', async ({ page }) => {
    const t = await noteText(page, id);
    for (const s of ['signature verification', 'STM32F446', 'pqm4', 'invalid signatures accepted', 'other FN-DSA implementations', 'c-fn-dsa', 'Go port', '64-bit', 'unlike the signing-side leakage', 'not a mathematical break', 'physical access', 'does not reproduce']) {
      expect(t).toContain(s);
    }
  });
  test('(d) no break/insecure wording next to a standardized primitive', async ({ page }) => {
    expect(breakWordingNearPrimitive(await noteText(page, id))).toEqual([]);
  });
});

test.describe('Exact-signer proof gap note (ePrint 2026/3113)', () => {
  const id = 'exact-signer-gap';
  test('(a) source ID and paper PDF', async ({ page }) => {
    const t = await noteText(page, id);
    expect(t).toContain('ePrint 2026/3113');
    expect(t).toContain('Garg');
    await expect(page.locator(`#${id} a`)).toHaveAttribute('href', EXACT_SIGNER_PDF);
  });
  test('(b) date and classification', async ({ page }) => {
    const t = await noteText(page, id);
    expect(t).toContain('8 December 2026');
    expect(t).toContain('theoretical preprint · bounds conditional on the stated query budget');
  });
  test('(c) scope caveats and figures from Tables 1 and 4', async ({ page }) => {
    const t = await noteText(page, id);
    for (const s of ['exact signer', 'already approximates the one the proof analyzes', 'even with exact arithmetic', 'Falcon-512', '0.90 bits', '93 fractional bits', 'Table 4', 'Table 1', '4.19 bits', '3.5 bits', '112.3 bits', 'proposes a replacement', 'not a forgery', 'not an adopted precision requirement', 'physical side-channel', 'synthetic sampler']) {
      expect(t).toContain(s);
    }
    await expect(page.locator(`#${id} sup`)).toHaveText('64');
    // It sits at the FFO citation boundary.
    expect(await page.locator('#ffo-boundary + #exact-signer-gap').count()).toBe(1);
  });
  test('(d) no break/insecure wording next to a standardized primitive', async ({ page }) => {
    expect(breakWordingNearPrimitive(await noteText(page, id))).toEqual([]);
  });
});

test('(e) lesson text outside the research notes matches the reviewed baseline', async ({ page }) => {
  const baseline = JSON.parse(readFileSync(join(here, 'claims-baseline.json'), 'utf8'));
  await page.goto('./');
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(800);
  // Assert the complete new bibliography before preserving the original copy snapshot.
  await expectFurtherReading(page);
  await page.locator('#further-reading').evaluate(el => el.remove());
  const ids = JSON.stringify(NOTE_IDS);
  const visible = String(await page.evaluate(`(${ids}).forEach((id) => document.getElementById(id)?.remove()), document.body.innerText`));
  const all = String(await page.evaluate(`document.body.textContent`));
  const sha = (s: string) => createHash('sha256').update(normalise(s)).digest('hex');
  // Check the new wording explicitly. Preserve the existing snapshot for all other text.
  const scopeText = "Quantum computers exist today. Fault tolerance controls errors. Q-Day for signatures would mean a quantum computer could forge signatures under real public keys in a practical time.";
  expect(all).toContain(scopeText);
  const messageScope = 'Illustrative Sign needs at least one non-whitespace character. The WebAssembly signer in Panel 6 accepts a zero-byte message.';
  expect(all).toContain(messageScope);
  const priorCopy = (text: string) => text
    .split(scopeText).join("Quantum computers already exist. Threatening deployed RSA or elliptic-curve signatures would take a much larger, fault-tolerant machine.")
    .replace(messageScope + ' ', '');
  const priorVisible = priorCopy(visible);
  const priorAll = priorCopy(all);
  const snapshot = {
    sha256: sha(priorVisible),
    length: normalise(priorVisible).length,
    textContentSha256: sha(priorAll),
    textContentLength: normalise(priorAll).length,
  };
  expect(snapshot).toEqual({
    sha256: baseline.sha256,
    length: baseline.length,
    textContentSha256: baseline.textContentSha256,
    textContentLength: baseline.textContentLength,
  });
});

test('(f) README carries the same citations and labels', () => {
  const readme = readFileSync(join(repoRoot, 'README.md'), 'utf8');
  expect(readme).toContain('[Falcon Punch, ePrint 2026/3095](https://eprint.iacr.org/2026/3095)');
  expect(readme).toContain('preprint · demonstrated under a physical fault model');
  expect(readme).toContain(`ePrint 2026/3113](${EXACT_SIGNER_PDF})`);
  expect(readme).toContain('theoretical preprint · bounds conditional on the stated query budget');
  expect(readme).toContain('4.19 bits');
  expect(readme.replace(EXACT_SIGNER_PDF, '')).not.toMatch(/opencryptology\.org|utm_/);
  const proofLine = readme.split('\n').find((l) => l.startsWith('- **Proof and implementation boundaries.**'))!;
  expect(proofLine).toContain('ePrint 2026/3113');
  expect(breakWordingNearPrimitive(readme.split('\n').filter((l) => /2026\/3095|2026\/3113/.test(l)).join(' '))).toEqual([]);
});
