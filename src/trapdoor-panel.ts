/**
 * Panel 7 — real trapdoor signing at toy scale.
 *
 * Everything rendered here is computed by `src/trapdoor.ts` from the key the
 * learner just generated: the NTRU equation's left-hand side coefficient by
 * coefficient, the measured squared norms of every signing attempt, the
 * verification equation's mismatch count. Nothing is narrated in advance and
 * nothing is switched on which button was pressed — the four rows of the
 * comparison table all come from the same measurement, so the "trapdoor helps"
 * conclusion is a reading of four numbers rather than a caption.
 */

import {
  TOY_BOUND_SQ,
  TOY_N,
  TOY_Q,
  TOY_SIGMA,
  damageTrapdoor,
  forgeWithoutTrapdoor,
  generateTrapdoorKey,
  signWithTrapdoor,
  strippedBasis,
  trapdoorBasis,
  verifyTrapdoor,
  type ForgeResult,
  type TrapdoorKeyPair,
  type TrapdoorSignResult,
  type TrapdoorVerifyResult
} from './trapdoor';

type Comparison = {
  full: TrapdoorSignResult | null;
  fullVerify: TrapdoorVerifyResult | null;
  half: TrapdoorSignResult | null;
  forged: ForgeResult | null;
  message: string | null;
};

const fmt = (v: bigint | number): string => v.toLocaleString('en-US');
const poly = (p: bigint[] | number[]): string => `[${p.map((x) => String(x)).join(', ')}]`;
const esc = (s: string): string =>
  s.replace(/&/gu, '&amp;').replace(/</gu, '&lt;').replace(/>/gu, '&gt;').replace(/"/gu, '&quot;');

export function trapdoorPanelHtml(): string {
  return `
      <section class="panel" id="panel-7" aria-labelledby="p7-title">
        <h2 id="p7-title">Panel 7 — Real NTRU trapdoor at toy scale (n = ${TOY_N}, Babai round-off)</h2>
        <p>
          Panels 2 and 3 run an illustrative flow that, as it says there, <strong>never reads the private key</strong>.
          This panel is the mechanism that flow is missing. It samples (f, g) from Falcon's own key distribution
          (σ = 1.17·√(q/2n) = ${TOY_SIGMA.toFixed(2)} at this n), then <strong>solves the NTRU equation
          f·G − g·F = q</strong> exactly, in BigInt arithmetic, for the trapdoor completion (F, G). Signing is Babai
          round-off against the resulting ${2 * TOY_N}-dimensional basis; verification is Falcon's real equation
          <code class="mono">s₁ + s₂·h ≡ c (mod q)</code> together with the norm bound. The private key is
          load-bearing here, and the buttons below take it away in two different ways to show it.
        </p>
        <p class="small-note">
          <strong>Classroom parameters:</strong> n = ${TOY_N} and q = ${TOY_Q}, so the lattice is ${2 * TOY_N}-dimensional.
          Falcon-512's is 1,024-dimensional. This one offers <strong>no security at all</strong> — LLL would recover
          the trapdoor from h in milliseconds. It is a mechanism exhibit, not a cipher.
          It also uses Babai <strong>round-off</strong>, not Falcon's randomized fast-Fourier Gaussian sampler. Round-off
          is the NTRUSign approach and it <em>leaks</em>: each signature is a point in the fundamental parallelepiped of
          the secret basis. <a href="https://doi.org/10.1007/s00145-008-9031-0">Nguyen–Regev, §§5.1.1–5.1.2</a>,
          report <strong>90,000 signatures</strong> without using NTRU lattice symmetries and
          <strong>as few as 400 signatures</strong> when using those symmetries. Both are results for
          unperturbed NTRUSign-251; neither is a trace count for Falcon or this toy panel.
        </p>
        <p class="small-note" id="td-retry-scope">
          Each toy attempt samples a 16-byte nonce and hashes again before rounding. The
          <a href="https://falcon-sign.info/falcon.pdf#page=39">Falcon v1.2 signing algorithm</a>
          draws a 40-byte salt once for the message and keeps the challenge fixed while it resamples
          the signature pair. Panel 6 runs that reference implementation.
        </p>

        <p class="small-note" id="td-message-scope">This toy panel uses the message from Panel 3.
          If that field is empty, the toy panel uses the literal text <code>Falcon</code>.</p>
        <div class="actions">
          <button id="td-keygen" class="btn" type="button">1 · Generate a real trapdoor key</button>
          <button id="td-sign" class="btn" type="button" aria-describedby="td-message-scope" disabled>2 · Sign with the full trapdoor</button>
          <button id="td-half" class="btn" type="button" disabled>3 · Attempt signing with an incomplete n-row basis</button>
          <button id="td-forge" class="btn" type="button" disabled>4 · Forge with no private key</button>
          <button id="td-damage" class="btn" type="button" disabled>5 · Damage one coefficient of F</button>
        </div>

        <div id="td-key" class="output" aria-live="polite"></div>
        <div id="td-sign-out" class="output" aria-live="polite"></div>
        <div id="td-compare" class="output" aria-live="polite"></div>
      </section>`;
}

function keyHtml(key: TrapdoorKeyPair): string {
  const lhs = key.equationLhs;
  const wanted = [BigInt(key.q), ...new Array(key.n - 1).fill(0n)];
  const rows = lhs
    .map(
      (v, i) =>
        `<tr><th scope="row">x<sup>${i}</sup></th><td class="mono">${v}</td><td class="mono">${wanted[i]}</td><td>${
          v === wanted[i] ? '✅' : '❌'
        }</td></tr>`
    )
    .join('');
  return `
    <p><strong>Key generated.</strong> ${key.keygenAttempts === 1 ? 'The first' : `Draw ${key.keygenAttempts} of`} (f, g)
    gave coprime resultants, so the NTRU equation was solvable.</p>
    <div class="table-wrap" tabindex="0">
      <table>
        <caption>Private basis, computed just now (coefficients in Z[x]/(x<sup>${key.n}</sup>+1))</caption>
        <tbody>
          <tr><th scope="row">f</th><td class="mono" id="td-f">${poly(key.f)}</td></tr>
          <tr><th scope="row">g</th><td class="mono">${poly(key.g)}</td></tr>
          <tr><th scope="row">F <em>(solved)</em></th><td class="mono" id="td-F">${poly(key.F)}</td></tr>
          <tr><th scope="row">G <em>(solved)</em></th><td class="mono">${poly(key.G)}</td></tr>
          <tr><th scope="row">h <em>(public)</em></th><td class="mono">${poly(key.h)}</td></tr>
        </tbody>
      </table>
    </div>
    <div class="table-wrap" tabindex="0">
      <table>
        <caption>The NTRU equation f·G − g·F, evaluated coefficient by coefficient</caption>
        <thead><tr><th scope="col">Term</th><th scope="col">Computed</th><th scope="col">Required</th><th scope="col"></th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
    <p id="td-eq-verdict">${
      key.equationHolds
        ? `✅ <strong>f·G − g·F = q exactly.</strong> (F, G) is a genuine trapdoor completion, so the basis has all ${
            2 * key.n
          } rows.`
        : '❌ <strong>The NTRU equation does NOT hold.</strong> This basis spans the wrong lattice and nothing signed with it will verify.'
    }</p>
    <p class="small-note">
      ‖(g, −f)‖² = ${fmt(key.shortBasisNormSq)} · ‖(G, −F)‖² = ${fmt(key.completionNormSq)}.
      Both are far below q² = ${fmt(TOY_Q * TOY_Q)}, which is what makes round-off land close to the target.
    </p>`;
}

function attemptsHtml(result: TrapdoorSignResult, title: string): string {
  const rows = result.attempts
    .map(
      (a) =>
        `<tr><th scope="row">${a.attempt}</th><td class="mono">${fmt(a.normSq)}</td><td>${
          a.accepted ? '✅ accepted' : '❌ over the bound'
        }</td></tr>`
    )
    .join('');
  return `
    <div class="table-wrap" tabindex="0">
      <table>
        <caption>${esc(title)} — every attempt's measured ‖s‖², bound β² = ${fmt(TOY_BOUND_SQ)}</caption>
        <thead><tr><th scope="col">Attempt</th><th scope="col">‖s‖² (measured)</th><th scope="col">Verdict</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>`;
}

function verifyHtml(v: TrapdoorVerifyResult, label: string): string {
  return `
    <div class="table-wrap" tabindex="0">
      <table>
        <caption>${label} — verified with h alone</caption>
        <thead><tr><th scope="col">Check</th><th scope="col">Result</th></tr></thead>
        <tbody>
          <tr><th scope="row">s₁ + s₂·h ≡ c (mod q)</th><td>${
            v.equationOk ? '✅ holds for all coefficients' : `❌ fails on ${v.mismatches} of ${TOY_N} coefficients`
          }</td></tr>
          <tr><th scope="row">‖(s₁, s₂)‖² ≤ β²</th><td>${
            v.normOk ? `✅ ${fmt(v.normSq)} ≤ ${fmt(v.bound)}` : `❌ ${fmt(v.normSq)} &gt; ${fmt(v.bound)}`
          }</td></tr>
          <tr><th scope="row">Overall</th><td>${v.overall ? '✅ <strong>VALID</strong>' : '❌ <strong>REJECTED</strong>'}</td></tr>
        </tbody>
      </table>
    </div>`;
}

function comparisonHtml(state: Comparison): string {
  const rows: Array<[string, string, string]> = [];
  if (state.full?.signature) {
    rows.push([
      `Full trapdoor (f, g, F, G) — ${2 * TOY_N} basis rows`,
      fmt(state.full.signature.normSq),
      state.fullVerify?.overall ? '✅ accepted' : '❌ rejected'
    ]);
  }
  if (state.half) {
    rows.push([
      `Incomplete rank-${TOY_N} basis — rotations of (g, −f) only, ${TOY_N} basis rows`,
      state.half.bestNormSq === null ? '—' : `${fmt(state.half.bestNormSq)} (best of ${state.half.attempts.length})`,
      state.half.signature ? '✅ accepted' : '❌ rejected — every attempt over the bound'
    ]);
  }
  if (state.forged) {
    rows.push([
      'No private key at all — forger',
      `${fmt(state.forged.bestNormSq)} (best of ${state.forged.tries})`,
      '❌ rejected — equation holds, norm does not'
    ]);
  }
  if (rows.length < 2) return '';

  const body = rows
    .map(([who, norm, verdict]) => `<tr><th scope="row">${who}</th><td class="mono">${norm}</td><td>${verdict}</td></tr>`)
    .join('');

  let reading = '';
  if (state.full?.signature && state.half?.bestNormSq && state.forged) {
    const trapdoorAdvantage = Number(state.half.bestNormSq) / Number(state.full.signature.normSq);
    const halfVsNone = Number(state.half.bestNormSq) / Number(state.forged.bestNormSq);
    /**
     * Both halves of this sentence used to be unconditional, and both were wrong.
     *
     * "Came within N× of someone holding no key whatsoever" was direction-blind: the ratio
     * is the rank-deficient signer's best norm over the forger's, and over 60 engine runs it
     * ranged 0.50–22.98, landing BELOW 1 in 5 of them (8.3%). At 22.98 the phrasing describes
     * being 23× worse as "coming within"; at 0.50 it describes being twice as good the same way.
     *
     * "Half a trapdoor is not half an advantage; it is none" is a claim about what a holder
     * of (f, g) can do, and the experiment does not show it. `generateTrapdoorKey` above
     * derives (F, G) from (f, g) by solving the NTRU equation — a (f, g) holder can run that
     * same solve. What this button withholds is the completion procedure, not merely secret
     * data, so the honest conclusion is the narrow one about a rank-deficient basis.
     */
    const direction =
      halfVsNone >= 1
        ? `<strong>${halfVsNone.toFixed(1)}×</strong> longer than`
        : `<strong>${(1 / halfVsNone).toFixed(1)}×</strong> shorter than`;
    reading = `<p id="td-reading">Read off the three numbers above: the full trapdoor produced a vector
      <strong>${trapdoorAdvantage.toFixed(0)}×</strong> shorter in squared norm than the best attempt from the
      incomplete basis, which in turn came out ${direction} the best attempt from someone holding no key at all —
      and both of those were rejected. Withholding the completion rows leaves a rank-deficient basis, so round-off
      cannot cancel the target in all ${2 * TOY_N} directions. That measured gap illustrates what the completed basis changes in this toy round-off experiment; it is
      not the full security argument for Falcon. The illustrative flow in Panel 3 cannot show even this dependency,
      because that flow never reads the private key at all.</p>
      <p class="small-note" id="td-reading-caveat">What this does <em>not</em> show: that a party holding (f, g) is
      no better off than the public. Key generation above derives (F, G) from (f, g) by solving f·G − g·F = q, and
      an (f, g) holder can run that same solve. This button withholds the completion <em>procedure</em>, not just
      secret data — the measured result is about a deliberately rank-deficient basis, not about what half a key is
      worth.</p>`;
  }

  const message = state.message;
  const caption =
    message === null
      ? 'Same public key, same verifier — three signers, measured'
      : `Same public key, same verifier, and all three on the message <span class="mono" id="td-experiment-message">${esc(message)}</span> — measured`;

  return `
    <div class="table-wrap" tabindex="0">
      <table>
        <caption>${caption}</caption>
        <thead><tr><th scope="col">Signer</th><th scope="col">Shortest ‖s‖² achieved</th><th scope="col">Verifier's answer</th></tr></thead>
        <tbody>${body}</tbody>
      </table>
    </div>${reading}`;
}

export function wireTrapdoorPanel(root: HTMLElement, getMessage: () => string): void {
  const keygenBtn = root.querySelector<HTMLButtonElement>('#td-keygen');
  const signBtn = root.querySelector<HTMLButtonElement>('#td-sign');
  const halfBtn = root.querySelector<HTMLButtonElement>('#td-half');
  const forgeBtn = root.querySelector<HTMLButtonElement>('#td-forge');
  const damageBtn = root.querySelector<HTMLButtonElement>('#td-damage');
  if (!keygenBtn || !signBtn || !halfBtn || !forgeBtn || !damageBtn) return;

  const keyOutput = root.querySelector<HTMLElement>('#td-key');
  const signOutput = root.querySelector<HTMLElement>('#td-sign-out');
  const compareOutput = root.querySelector<HTMLElement>('#td-compare');
  let key: TrapdoorKeyPair | null = null;
  let revision = 0;
  const state: Comparison = { full: null, fullVerify: null, half: null, forged: null, message: null };

  function setHtml(host: HTMLElement | null, html: string, tone: 'ok' | 'warn' | 'bad' | null): void {
    if (!host) return;
    host.classList.remove('ok', 'warn', 'bad');
    if (tone) host.classList.add(tone);
    host.innerHTML = html;
  }

  const refreshComparison = () => setHtml(compareOutput, comparisonHtml(state), null);
  const clearEvidence = () => {
    revision++;
    state.full = null;
    state.fullVerify = null;
    state.half = null;
    state.forged = null;
    state.message = null;
    setHtml(signOutput, '', null);
    refreshComparison();
  };

  root.querySelector('#message-input')?.addEventListener('input', clearEvidence);

  keygenBtn.addEventListener('click', () => {
    clearEvidence();
    key = null;
    const controls = [signBtn, halfBtn, forgeBtn, damageBtn];
    controls.forEach((button) => { button.disabled = true; });
    try {
      key = generateTrapdoorKey();
    } catch (err) {
      const message = err instanceof Error ? err.message : 'unknown error';
      setHtml(keyOutput, `<p>Key generation failed: ${esc(message)}</p>`, 'bad');
      return;
    }
    setHtml(keyOutput, keyHtml(key), key.equationHolds ? 'ok' : 'bad');
    controls.forEach((button) => { button.disabled = false; });
  });

  function bindAction(
    button: HTMLButtonElement,
    run: (key: TrapdoorKeyPair, message: string, isCurrent: () => boolean) => Promise<void>
  ): void {
    button.addEventListener('click', async () => {
      if (!key) return;
      const message = getMessage();
      if (state.message !== message) clearEvidence();
      state.message = message;
      const started = ++revision;
      const isCurrent = () => revision === started && button.isConnected;
      setHtml(signOutput, '<p>Running the check for the current message…</p>', null);
      try {
        await run(key, message, isCurrent);
      } catch {
        if (isCurrent()) setHtml(signOutput, '<p>The check could not finish. Try again.</p>', 'bad');
      }
    });
  }

  bindAction(signBtn, async (key, message, isCurrent) => {
    const signed = await signWithTrapdoor(key, message, trapdoorBasis(key));
    if (!isCurrent()) return;
    const sig = signed.signature;
    const verified = sig ? await verifyTrapdoor(key.h, message, sig) : null;
    if (!isCurrent()) return;
    state.full = signed;
    state.fullVerify = verified;
    setHtml(
      signOutput,
      `${attemptsHtml(state.full, `Signing “${message}” with all ${state.full.basisRows} basis rows`)}
       ${
         sig
           ? `<div class="table-wrap" tabindex="0"><table>
                <caption>The signature</caption>
                <tbody>
                  <tr><th scope="row">nonce</th><td class="mono">${sig.nonceHex}</td></tr>
                  <tr><th scope="row">s₁</th><td class="mono">${poly(sig.s1)}</td></tr>
                  <tr><th scope="row">s₂</th><td class="mono">${poly(sig.s2)}</td></tr>
                  <tr><th scope="row">‖s‖²</th><td class="mono">${fmt(sig.normSq)}</td></tr>
                </tbody></table></div>
              ${state.fullVerify ? verifyHtml(state.fullVerify, 'Verification') : ''}`
           : '<p>❌ No attempt cleared the bound. With the full basis this is rare; press again.</p>'
       }`,
      state.fullVerify?.overall ? 'ok' : 'bad'
    );
    refreshComparison();
  });

  bindAction(halfBtn, async (key, message, isCurrent) => {
    const signed = await signWithTrapdoor(key, message, strippedBasis(key));
    if (!isCurrent()) return;
    state.half = signed;
    setHtml(
      signOutput,
      `<p><strong>Signing against an incomplete rank-${TOY_N} basis.</strong> Only the rotations of (g, −f) are
        supplied; the ${TOY_N} rows that (F, G) contributed are withheld, so the basis spans a
        ${state.half.basisRows}-dimensional sublattice of a ${2 * TOY_N}-dimensional one. Round-off still lands in the right coset — the
        verification equation will still hold — but it cannot cancel the target's components in the
        directions the missing rows spanned.</p>
       ${attemptsHtml(state.half, `Signing “${message}” with ${state.half.basisRows} of ${2 * TOY_N} basis rows`)}
       <p>${
         state.half.signature
           ? '⚠️ An attempt unexpectedly cleared the bound.'
           : `❌ <strong>All ${state.half.attempts.length} attempts rejected.</strong> Shortest achieved: ‖s‖² = ${fmt(
               state.half.bestNormSq ?? 0n
             )}, against a bound of ${fmt(TOY_BOUND_SQ)}.`
       }</p>`,
      state.half.signature ? 'warn' : 'bad'
    );
    refreshComparison();
  });

  bindAction(forgeBtn, async (key, message, isCurrent) => {
    const forged = await forgeWithoutTrapdoor(key.h, message, TOY_N, TOY_Q, 200);
    if (!isCurrent()) return;
    const v = await verifyTrapdoor(key.h, message, forged.signature);
    if (!isCurrent()) return;
    state.forged = forged;
    setHtml(
      signOutput,
      `<p><strong>Forging with h alone.</strong> Anyone can satisfy the verification <em>equation</em>: pick s₂ freely,
        then set s₁ = c − s₂·h (mod q). The forger below did that ${state.forged.tries} times and kept the shortest
        result. Note which check catches it.</p>
       ${verifyHtml(v, 'Verification of the forged signature')}
       <p>Best of ${state.forged.tries} forgery attempts: ‖s‖² = ${fmt(state.forged.bestNormSq)} —
       ${(Number(state.forged.bestNormSq) / Number(TOY_BOUND_SQ)).toFixed(0)}× over the bound. Trying harder does not
       help: s₁ is forced to be uniform over the whole of [−q/2, q/2), so the norm is set by q, not by effort.
       Making it short is the lattice problem, and the trapdoor is the only known shortcut.</p>`,
      'bad'
    );
    refreshComparison();
  });

  bindAction(damageBtn, async (key, message, isCurrent) => {
    const damaged = damageTrapdoor(key, 3, 7n);
    const signed = await signWithTrapdoor(damaged, message, trapdoorBasis(damaged));
    if (!isCurrent()) return;
    const verified = signed.signature ? await verifyTrapdoor(key.h, message, signed.signature) : null;
    if (!isCurrent()) return;
    const lhs = damaged.equationLhs;
    setHtml(
      signOutput,
      `<p><strong>One coefficient of F changed (F[3] += 7), nothing else touched.</strong> This is the check that the
        private key is load-bearing: if signing ignored it, the signature would be unaffected.</p>
       <p>f·G − g·F is now <code class="mono">${poly(lhs)}</code>, which ${
         damaged.equationHolds ? 'still equals q' : `no longer equals q = ${TOY_Q}`
       }, so the second half of the basis no longer lies in the lattice.</p>
       ${
         signed.signature
           ? `${attemptsHtml(signed, 'Signing with the damaged trapdoor')}
              ${verified ? verifyHtml(verified, 'Verification against the UNDAMAGED public key') : ''}`
           : `<p>No attempt cleared the bound with the damaged basis (best ‖s‖² = ${fmt(
               signed.bestNormSq ?? 0n
             )}), so there is nothing to present to the verifier.</p>`
       }
       <p>${
         verified && !verified.overall
           ? `✅ <strong>Rejected</strong>${
               verified.equationOk
                 ? ' on the norm check.'
                 : ` — the equation failed on ${verified.mismatches} of ${TOY_N} coefficients.`
             } Change seven in one coefficient of the private key and the signature stops verifying. That is what it means for signing to depend on the key.`
           : verified
             ? '⚠️ The damaged key still produced a verifying signature, which would be a defect in this exhibit.'
             : '✅ The damaged key could not even produce a candidate signature.'
       }</p>`,
      verified?.overall ? 'warn' : 'bad'
    );
  });
}
