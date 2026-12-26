import { createAttackState, runAttackRound, type AttackState } from './attack';
import { BAD_BASIS_2D, GOOD_BASIS_2D, babaiRound, closestLatticePoint, squaredDistance, type Vec2 } from './babai';
import { comparisonRowsLevel1, comparisonRowsLevel5, references, type SignatureRow, FALCON_SIG_FOOTNOTE } from './compare';
import {
  PARAMETER_SETS,
  flipSignatureCoefficient,
  forgeRandomSignature,
  forgeShortSignature,
  generateFalconKeyPair,
  parseSignatureJson,
  publicKeyFingerprint,
  signFalconIllustrative,
  signatureToJson,
  summarizeSignature,
  verifyFalconIllustrative,
  type FalconKeyPair,
  type FalconParameterSet,
  type FalconParameterSetName,
  type SignResult,
  type VerifyResult
} from './falcon';
import {
  buildLatticePoints,
  projectSignatureVector,
  simulateSamplerTimings,
  type SamplerMode,
  type TimingSample
} from './ntru';
import { loadQuizState, resetQuizState, saveQuizAnswer } from './quiz-state';
import { runRealFalcon } from './real-falcon';
import { startTour } from './tour';
import { trapdoorPanelHtml, wireTrapdoorPanel } from './trapdoor-panel';

type UIState = {
  parameterSetName: FalconParameterSetName;
  keyPair: FalconKeyPair | null;
  signResult: SignResult | null;
  verifyResult: VerifyResult | null;
  copyPending: boolean;
  signedMessage: string;
  message: string;
  samplerMode: SamplerMode;
  latticeBasisMode: 'private' | 'public';
  latticeTarget: Vec2 | null;
  samplerHasRun: boolean;
  attackState: AttackState | null;
  attackRunning: boolean;
};

const DEFAULT_MESSAGE = 'Falcon keeps signatures compact for bandwidth-constrained links.';

// Share links carry the message in the hash (#m=<base64url>) so a teacher can
// hand students a pre-loaded exercise. Read once at startup; a bad hash just
// falls back to the default.
function initialMessage(): string {
  try {
    const m = new URLSearchParams(window.location.hash.slice(1)).get('m');
    if (m === null) return DEFAULT_MESSAGE;
    const bytes = Uint8Array.from(atob(m.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
    // Match the textarea API, which represents pasted and typed line breaks as LF.
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes).replace(/\r\n?/g, '\n');
  } catch {
    return DEFAULT_MESSAGE;
  }
}

function encodeShareMessage(message: string): string {
  const bytes = new TextEncoder().encode(message);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

const state: UIState = {
  parameterSetName: 'Falcon-512',
  keyPair: null,
  signResult: null,
  verifyResult: null,
  copyPending: false,
  signedMessage: '',
  message: initialMessage(),
  samplerMode: 'constant-time',
  latticeBasisMode: 'private',
  latticeTarget: null,
  samplerHasRun: false,
  attackState: null,
  attackRunning: false
};

function currentSet(): FalconParameterSet {
  return PARAMETER_SETS[state.parameterSetName];
}

function bytesBar(value: number, max: number, padded = false): string {
  const pct = Math.max(4, Math.round((value / max) * 100));
  return `<div class="bar-wrap"><div class="bar" style="width:${pct}%"></div><span>${value} B${padded ? ' padded' : ''}</span></div>`;
}

function tableRows(rows: SignatureRow[]): string {
  return rows
    .map(
      (r) => `
      <tr>
        <th scope="row">${r.parameterSet}</th>
        <td>${r.nistCategory}</td>
        <td>${r.publicKeyBytes}</td>
        <td>${r.paddedSignatureNote ? `${r.signatureBytes} padded<sup title="${r.paddedSignatureNote}">†</sup>` : r.signatureBytes}</td>
        <td>${r.keygenTimeMs ?? '—'}</td>
        <td>${r.signTimeMs ?? '—'}</td>
        <td>${r.verifyTimeMs ?? '—'}</td>
        <td>${r.securityAssumption}</td>
        <td>${r.implementationComplexity}</td>
      </tr>
    `
    )
    .join('');
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function latticeCoordinates(point: Vec2): string {
  const format = (coordinate: number) => coordinate < 0 ? `−${-coordinate}` : String(coordinate);
  return `(${format(point.x)}, ${format(point.y)})`;
}

function latticeView(): { svg: string; caption: string } {
  const isPrivate = state.latticeBasisMode === 'private';
  const basis = isPrivate ? GOOD_BASIS_2D : BAD_BASIS_2D;
  const points = buildLatticePoints(GOOD_BASIS_2D); // same lattice under either basis
  const circles = points
    .map((p) => {
      const cx = 150 + p.x;
      const cy = 150 - p.y;
      const cls = p.short ? 'lattice-point short' : 'lattice-point';
      return `<circle class="${cls}" cx="${cx.toFixed(1)}" cy="${cy.toFixed(1)}" r="3" />`;
    })
    .join('');

  const lineClass = isPrivate ? 'basis-line private' : 'basis-line public';
  const basisLineA = `<line x1="150" y1="150" x2="${150 + basis.ax}" y2="${150 - basis.ay}" class="${lineClass}" />`;
  const basisLineB = `<line x1="150" y1="150" x2="${150 + basis.bx}" y2="${150 - basis.by}" class="${lineClass}" />`;

  let sigOverlay = '';
  if (state.signResult) {
    const v = projectSignatureVector(state.signResult.signature.s);
    const sx = Math.max(-130, Math.min(130, v.x));
    const sy = Math.max(-130, Math.min(130, v.y));
    sigOverlay = `
      <line x1="150" y1="150" x2="${150 + sx}" y2="${150 - sy}" class="sig-vector" />
      <circle cx="${150 + sx}" cy="${150 - sy}" r="6" class="sig-point" />
      <text x="${150 + sx + 8}" y="${150 - sy - 6}" class="svg-label">s (projected)</text>
    `;
  }

  let babaiOverlay = '';
  let verdict = '';
  let coordinates = '';
  if (state.latticeTarget) {
    const t = state.latticeTarget;
    const snapped = babaiRound(basis, t).point;
    const truest = closestLatticePoint(GOOD_BASIS_2D, t);
    const errDist = squaredDistance(snapped, t);
    const bestDist = squaredDistance(truest, t);
    // The canvas uses integer coordinates, so squared distances compare exactly.
    const found = errDist === bestDist;
    const tx = 150 + t.x;
    coordinates = `Target ${latticeCoordinates(t)}. Rounded point ${latticeCoordinates(snapped)}. Reference closest point ${latticeCoordinates(truest)}.`;
    const ty = 150 - t.y;
    const sx = 150 + snapped.x;
    const sy = 150 - snapped.y;
    babaiOverlay = `
      <circle cx="${150 + truest.x}" cy="${150 - truest.y}" r="8" class="true-closest" />
      <line x1="${tx}" y1="${ty}" x2="${sx}" y2="${sy}" class="babai-error ${found ? 'hit' : 'miss'}" />
      <circle cx="${sx}" cy="${sy}" r="5" class="babai-snap ${found ? 'hit' : 'miss'}" />
      <path d="M ${tx - 6} ${ty - 6} L ${tx + 6} ${ty + 6} M ${tx - 6} ${ty + 6} L ${tx + 6} ${ty - 6}" class="target-x" />
    `;
    verdict = found
      ? ` <strong>✅ In this two-dimensional illustration, Babai rounding with the ${isPrivate ? 'private short' : 'public long'} basis reached a closest lattice point</strong> (squared distance ${errDist}).`
      : ` <strong>❌ Babai rounding with the ${isPrivate ? 'private short' : 'public long'} basis missed</strong> — its squared distance is ${errDist}, and the enumerated minimum (dashed ring) is ${bestDist}.`;
  }

  const caption = state.latticeTarget
    ? `Both bases generate the <em>same</em> lattice — only their shape differs.${verdict} ${coordinates} This two-dimensional search can enumerate a closest point. The dashed ring shows one such point when distances tie. Real Falcon works in dimension ${currentSet().params.n * 2} and uses its trapdoor for randomized short-vector sampling; this toy result is not a proof of exact high-dimensional nearest-point solving.`
    : `Click or drag anywhere on the grid to place a target ✕ (arrow keys work too), then switch bases. The ${isPrivate ? 'short, near-orthogonal <strong>private</strong> basis' : 'long, skewed <strong>public</strong> basis'} is drawn from the origin. Signing = using the short basis to reach a lattice point close enough to a hash target — real Falcon samples one at random rather than taking the exact nearest point; the short basis is what makes that easy.`;

  const svg = `
    <svg
      id="lattice-svg"
      class="lattice interactive"
      viewBox="0 0 300 300"
      role="img"
      tabindex="0"
      aria-label="Interactive two-dimensional lattice: click or drag to place a target, or use the arrow keys to nudge it, and compare Babai rounding under the private and public bases"
    >
      <rect x="0" y="0" width="300" height="300" class="lattice-bg"></rect>
      ${basisLineA}
      ${basisLineB}
      <circle cx="150" cy="150" r="6" class="origin" />
      ${circles}
      ${sigOverlay}
      ${babaiOverlay}
    </svg>
  `;
  return { svg, caption };
}

function latticeControls(): string {
  return `
    <fieldset class="sampler-mode" aria-label="Lattice basis selector">
      <legend>Decode the target with…</legend>
      <label class="paramset-opt">
        <input type="radio" name="lattice-basis" value="private" ${state.latticeBasisMode === 'private' ? 'checked' : ''} />
        <span>Private short basis <small>(the trapdoor — what the signer holds)</small></span>
      </label>
      <label class="paramset-opt">
        <input type="radio" name="lattice-basis" value="public" ${state.latticeBasisMode === 'public' ? 'checked' : ''} />
        <span>Public long basis <small>(same lattice — what an attacker has)</small></span>
      </label>
    </fieldset>
    <div class="actions">
      <button id="lattice-random-btn" class="btn alt" type="button" aria-label="Place random target: on the lattice">Place random target</button>
      <button id="lattice-clear-btn" class="btn alt" type="button" aria-label="Clear target: the lattice target">Clear target</button>
    </div>
  `;
}

function renderComparisonBars(): string {
  const rows = [...comparisonRowsLevel1, ...comparisonRowsLevel5];
  const max = Math.max(...rows.map((r) => r.signatureBytes));
  return rows
    .map(
      (r) => `
      <div class="bar-row">
        <div class="bar-title">${r.parameterSet}</div>
        ${bytesBar(r.signatureBytes, max, Boolean(r.paddedSignatureNote))}
      </div>
    `
    )
    .join('');
}

function renderVisceralSize(): string {
  const encoder = new TextEncoder();
  const msgBytes = encoder.encode(state.message || '').length;
  const items: { label: string; sigBytes: number; paddedNote?: string }[] = [
    { label: 'Falcon-512', sigBytes: 666, paddedNote: 'Raw signatures vary in length: 647–664 B over 20,000 signatures' },
    { label: 'Falcon-1024', sigBytes: 1280, paddedNote: 'Raw signatures vary in length and can exceed the padded size: 1,259–1,284 B over 20,000 signatures' },
    { label: 'ML-DSA-44', sigBytes: 2420 },
    { label: 'ML-DSA-87', sigBytes: 4627 },
    { label: 'SLH-DSA-128s', sigBytes: 7856 }
  ];
  const max = items[items.length - 1].sigBytes + msgBytes;
  return items
    .map((it) => {
      const msgPct = (msgBytes / max) * 100;
      const sigPct = (it.sigBytes / max) * 100;
      const ratio = msgBytes === 0
        ? 'Ratio undefined for a zero-byte message'
        : `sig is ${(it.sigBytes / msgBytes).toFixed(1)}× your message`;
      return `
        <div class="vsize-row">
          <div class="vsize-title">${it.label} <span class="vsize-ratio">${ratio}</span></div>
          <div class="vsize-strip">
            <div class="vsize-msg" style="width:${msgPct}%" title="${msgBytes} B message"></div>
            <div class="vsize-sig" style="width:${sigPct}%" title="${it.sigBytes} B signature"></div>
            <span class="vsize-label"${it.paddedNote ? ` title="${it.paddedNote}"` : ''}>${msgBytes} B msg · ${it.sigBytes} B ${it.paddedNote ? 'padded ' : ''}sig</span>
          </div>
        </div>
      `;
    })
    .join('');
}

function renderTimingHistogram(samples: TimingSample[]): string {
  if (samples.length === 0) return '<p class="small-note">Run the sampler to see a timing histogram.</p>';
  const min = Math.min(...samples.map((s) => s.nanos));
  const max = Math.max(...samples.map((s) => s.nanos));
  const bucketCount = 24;
  const width = Math.max(1, max - min);
  const buckets = new Array<number>(bucketCount).fill(0);
  for (const s of samples) {
    const idx = Math.min(bucketCount - 1, Math.floor(((s.nanos - min) / width) * bucketCount));
    buckets[idx] += 1;
  }
  const peak = Math.max(...buckets, 1);
  const cols = buckets
    .map((count, i) => {
      const height = (count / peak) * 100;
      const lo = Math.round(min + (width * i) / bucketCount);
      const hi = Math.round(min + (width * (i + 1)) / bucketCount);
      return `<div class="histo-col" style="height:${height.toFixed(1)}%" title="${lo}–${hi} ns · ${count} samples"></div>`;
    })
    .join('');
  const verdict =
    state.samplerMode === 'leaky'
      ? `Wide spread (${min}–${max} ns, modelled). Timing depends on |sample| by construction. The lab generated both values. Reading this chart establishes the dependency in the model; real leakage requires separate evidence.`
      : `Tight cluster (${min}–${max} ns, modelled — see the warning above). The synthetic timing formula is independent of the sampled value. Falcon v1.2 §3.9.3 describes timing precautions for its real integer sampler; this chart does not test them.`;
  return `
    <div class="histo" role="img" aria-label="Simulated timing histogram">${cols}</div>
    <p class="small-note">${verdict}</p>
  `;
}

function renderChallengeStrip(): string {
  const sig = state.signResult?.signature;
  if (!sig) return '';
  const buckets = Math.min(96, sig.n);
  const cells: string[] = [];
  let weight = 0;
  for (let b = 0; b < buckets; b += 1) {
    const start = Math.floor(b * sig.n / buckets);
    const end = Math.floor((b + 1) * sig.n / buckets);
    let pos = 0;
    let neg = 0;
    for (let i = start; i < end; i += 1) {
      if (sig.challengePoly[i] > 0) pos += 1;
      else if (sig.challengePoly[i] < 0) neg += 1;
    }
    weight += pos + neg;
    const cls = pos > 0 && neg > 0 ? 'mixed' : pos > 0 ? 'pos' : neg > 0 ? 'neg' : 'zero';
    cells.push(`<div class="c-cell ${cls}" title="indices ${start}–${end - 1}: +${pos} / −${neg}"></div>`);
  }
  const hashHexShort = `${sig.hashHex.slice(0, 24)}…${sig.hashHex.slice(-24)}`;
  return `
    <div class="hash-challenge">
      <div class="hash-row"><span class="label">SHA-256(message ‖ nonce ‖ h):</span> <code class="mono">${hashHexShort}</code></div>
      <div class="label">Challenge polynomial c (n=${sig.n}, weight=${weight}, ±1 sparse):</div>
      <div class="c-strip" role="img" aria-label="Sparse challenge polynomial, ${sig.n} coefficients in ${buckets} groups, ${weight} nonzero">${cells.join('')}</div>
      <div class="c-legend"><span class="swatch pos"></span>+1 &nbsp; <span class="swatch neg"></span>−1 &nbsp; <span class="swatch zero"></span>0</div>
    </div>
  `;
}

function renderAttempts(result = state.signResult): string {
  if (!result) return '';
  const bound = result.rejectionBound;
  const rows = result.attempts
    .map((a, i) => {
      const pct = Math.min(140, Math.round((a.squaredNorm / bound) * 100));
      const cls = a.accepted ? 'attempt-row ok' : 'attempt-row bad';
      const label = a.accepted ? 'accepted ✅' : 'rejected ❌';
      return `
        <li class="${cls}" style="animation-delay:${i * 160}ms">
          <span class="attempt-n">try ${a.attempt}</span>
          <div class="attempt-bar"><div class="attempt-fill" style="width:${pct}%"></div><div class="attempt-bound" title="rejection bound"></div></div>
          <span class="attempt-norm mono">‖s‖² = ${a.squaredNorm} / ${bound}</span>
          <span class="attempt-verdict">${label}</span>
        </li>
      `;
    })
    .join('');
  const set = PARAMETER_SETS[result.signature.parameterSetName];
  return `
    <div class="attempts-block">
      <div class="attempts-header">Rejection-sampling loop · bound ‖s‖² ≤ ${bound} <span class="fidelity-tag">Demo constant</span></div>
      <ol class="attempts">${rows}</ol>
      <p class="small-note">
        ${bound} is this demo's own bound, tuned so the loop above runs a legible 1–3 times against this build's σ = 1.2 sampler.
        ${set.name}'s real bound is ⌊β²⌋ = ${set.publishedRejectionBoundSqNorm.toLocaleString()} — around
        ${Math.round(set.publishedRejectionBoundSqNorm / bound).toLocaleString()}× larger, because it applies to the pair (s₁, s₂) across 2n
        coefficients sampled at σ ≈ ${set.publishedSignatureSigma.toFixed(2)}, not to n coefficients at σ = 1.2. Do not read the number on the left as a Falcon parameter.
      </p>
    </div>
  `;
}

function renderVerifyBlock(v: VerifyResult, note?: string): string {
  const normIcon = v.normCheckOk ? '✅' : '❌';
  const hashIcon = v.recomputeCheckOk ? '✅' : '❌';
  const overall = v.overall
    ? '<span class="badge ok-badge">Verified</span>'
    : '<span class="badge bad-badge">Rejected</span>';
  return `
    <div class="verify-block">
      <div class="verify-row"><span>${normIcon}</span><span><strong>Norm check:</strong> ‖s‖² = ${v.observedSquaredNorm} ≤ ${v.rejectionBound} (demo constant, not Falcon's β²)? ${v.normCheckOk ? 'yes' : 'no'}</span></div>
      <div class="verify-row"><span>${hashIcon}</span><span><strong>Recompute check:</strong> hash(h·s − c) matches stored digest? ${v.recomputeCheckOk ? 'yes' : 'no'}</span></div>
      <div class="verify-row">${overall}</div>
      ${note ? `<p class="small-note">${note}</p>` : ''}
    </div>
  `;
}

function renderAttack(): string {
  const attack = state.attackState;
  if (!attack || attack.rounds.length === 0) {
    return '<p class="small-note">The correlation uses synthetic timings and the sample magnitudes known to the model. Real signatures are never collected here.</p>';
  }
  const last = attack.rounds[attack.rounds.length - 1];
  const pct = Math.round(last.leakFraction * 100);
  const leaky = attack.mode === 'leaky';
  const sigma = last.recoveredSigma;
  const sparkline = attack.rounds
    .map((r) => {
      const h = Math.max(2, r.leakFraction * 100);
      return `<div class="attack-spark-col" style="height:${h.toFixed(1)}%" title="${r.samplesObserved.toLocaleString()} synthetic samples: r²=${(r.leakFraction * 100).toFixed(1)}%"></div>`;
    })
    .join('');
  const verdict = attack.done
    ? leaky
      ? `<strong>The model assigns magnitude-dependent timings.</strong> The linear fit explains ${pct}% of the variance in the model’s known sample magnitudes (r = ${last.correlation.toFixed(3)}). The synthetic timings give a scale estimate of ${sigma?.toFixed(2) ?? 'unavailable'} (Gaussian input scale 1.20 before rounding). These figures describe the model.`
      : `<strong>The model assigns timings independently of magnitude.</strong> After ${last.samplesObserved.toLocaleString()} synthetic samples, the measured correlation within this simulated data is r = ${last.correlation.toFixed(3)}. Random variation can produce a nonzero sample correlation.${sigma === null ? ' The simulation produced no scale estimate.' : ''}`
    : `Generated ${last.samplesObserved.toLocaleString()} synthetic samples so far. Sample correlation r = ${last.correlation.toFixed(3)}.`;
  return `
    <div class="attack-block">
      <div class="attack-meter-row">
        <span class="attack-meter-label">Squared sample correlation (r²)</span>
        <div class="attack-meter" role="meter" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${pct}" aria-label="Squared correlation between synthetic timing and known sample magnitude as a percentage">
          <div class="attack-meter-fill ${leaky ? 'miss' : 'hit'}" style="width:${pct}%"></div>
        </div>
        <span class="attack-meter-pct mono">${pct}%</span>
      </div>
      <div class="attack-spark" role="img" aria-label="Squared correlation as the synthetic sample count grows">${sparkline}</div>
      <p class="small-note">${verdict}</p>
    </div>
  `;
}

type Quiz = {
  id: string;
  prompt: string;
  options: { text: string; correct?: boolean }[];
  explanation: string;
};

const quizzes: Record<string, Quiz> = {
  'signature-size': {
    id: 'signature-size',
    prompt: 'What explains the signature sizes compared in Panel 4?',
    options: [
      { text: 'Falcon uses elliptic curves instead of lattices.' },
      {
        text: 'The constructions, parameter choices and encodings all matter.',
        correct: true
      },
      { text: 'Falcon stores signatures using a more efficient text encoding.' },
      { text: 'Falcon truncates signatures to fit a fixed budget.' }
    ],
    explanation:
      'Falcon encodes a short vector from its NTRU trapdoor sampler. ML-DSA encodes a challenge, response and hint. Both signers can reject a candidate and retry. The selected parameters also matter: Falcon-512 targets category 1 and ML-DSA-44 targets category 2.'
  },
  q2: {
    id: 'q2',
    prompt: 'In Falcon, what plays the role of the "trapdoor" during signing?',
    options: [
      { text: 'The public modulus q.' },
      {
        text: 'The completed short NTRU basis — (f, g) extended by keygen with the solved completion (F, G) — which enables sampling short solutions to the challenge equation.',
        correct: true
      },
      { text: 'The signature nonce.' },
      { text: 'The hash function used to bind the message.' }
    ],
    explanation:
      'The private key supplies the short basis, which lets a signer efficiently sample a short solution to the challenge equation s₁ + s₂·h = c. Falcon relies on the assumed difficulty of finding such solutions from the public information at its intended parameters. Panel 3 illustrates a length check. Panel 7 shows how a completed basis is used for signing and verifies the equation and the norm bound at toy scale.'
  },
  q3: {
    id: 'q3',
    prompt:
      'The “Forge like a pro” button in the Forgery playground above produces a short s with no private key, and this demo’s verifier accepts it. What does that show about a norm check?',
    options: [
      { text: 'Nothing — real Falcon has no norm check either.' },
      {
        text: 'A norm bound checks length. Falcon also checks that the short vector solves the equation fixed by the message challenge.',
        correct: true
      },
      { text: 'The forger must have recovered the private key (f, g) from the public key h.' },
      { text: 'The demo’s Gaussian sampler is miscalibrated and produces vectors that are too long.' }
    ],
    explanation:
      'Falcon verification checks both the challenge equation s₁ + s₂·h = c and the norm bound. The trapdoor gives the signer an efficient way to sample short solutions. Panel 7 illustrates these checks at n = 8. Its finite trials establish the displayed outcomes for those samples. A security claim requires a separate argument about the scheme and its parameters.'
  },
  q4: {
    id: 'q4',
    prompt: 'When does Falcon clearly beat ML-DSA in practice?',
    options: [
      { text: 'When you want the simplest possible implementation.' },
      { text: 'When you must avoid lattice assumptions entirely.' },
      {
        text: 'When transmitted signature bytes are the binding constraint (TLS chains, IoT firmware, constrained radios) and you can ship a constant-time implementation.',
        correct: true
      },
      { text: 'When you need hash-only security assumptions.' }
    ],
    explanation:
      'Falcon’s edge is size. If implementation simplicity matters more, ML-DSA wins. If you need hash-only assumptions, SLH-DSA wins. Pick by your binding constraint.'
  },
  q5: {
    id: 'q5',
    prompt: 'What is the main reason Falcon’s Gaussian sampler must run in constant time?',
    options: [
      {
        text: 'Variable timing leaks information about the sampled value, which an attacker can integrate over many signatures to recover bits of the secret key.',
        correct: true
      },
      { text: 'Variable timing makes the signature larger.' },
      { text: 'Constant-time code runs faster on average.' },
      { text: 'Constant-time code is required by JavaScript engines.' }
    ],
    explanation:
      'Espitau, Fouque, Gérard & Tibouchi (ACM CCS 2017) demonstrated full key recovery on BLISS from its variable-time Gaussian sampler — read by branch tracing on a desktop CPU and by electromagnetic analysis on an 8-bit microcontroller, not by timing measurement. Falcon faces an analogous risk, which is why its integer sampler is specified to be isochronous — see Falcon spec §3.9.3.'
  }
};

function renderQuiz(q: Quiz): string {
  const opts = q.options
    .map(
      (o, i) => `
      <button class="quiz-option" type="button" data-quiz="${q.id}" data-correct="${o.correct ? 'true' : 'false'}" data-idx="${i}">
        ${escapeHtml(o.text)}
      </button>
    `
    )
    .join('');
  return `
    <div class="quiz" data-quiz-id="${q.id}">
      <div class="quiz-prompt"><strong>Check your understanding:</strong> ${escapeHtml(q.prompt)}</div>
      <div class="quiz-options">${opts}</div>
      <div class="quiz-feedback" data-quiz-feedback="${q.id}"></div>
    </div>
  `;
}

export function renderApp(root: HTMLElement): void {
  const theme = document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
  const set = currentSet();

  const lattice = latticeView();
  root.innerHTML = `
    <div class="page">
      <div class="hero">
        <button
          id="theme-toggle"
          class="theme-toggle"
          type="button"
          aria-label="${theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}"
          aria-pressed="${theme === 'dark' ? 'true' : 'false'}"
        >${theme === 'dark' ? '🌙' : '☀️'}</button>
        <header class="cl-hero">
          <div class="cl-hero-main">
            <h1 class="cl-hero-title">Falcon Seal</h1>
            <p class="cl-hero-sub">FN-DSA · FIPS 206 (in development) · NTRU-lattice signatures</p>
            <p class="cl-hero-desc">
              Explore the NTRU short-basis trapdoor, compare synthetic sampler timings, and sign and verify a message with Falcon-1024 in WebAssembly.
            </p>
          </div>
          <aside class="cl-hero-why" aria-label="Why it matters">
            <span class="cl-hero-why-label">WHY IT MATTERS</span>
            <p class="cl-hero-why-text">
              Quantum computers exist today. Fault tolerance controls errors. Q-Day for signatures would mean a quantum computer could forge signatures under real public keys in a practical time. Falcon produces the most compact signatures of the algorithms NIST selected for post-quantum signatures, so it fits where certificates and firmware updates are tight — but it is not a published standard yet: FIPS 206 (FN-DSA) is still in development, while ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) are final. Falcon implementations must protect signing from side channels. What timing can reveal depends on the implementation and the measurements.
            </p>
          </aside>
        </header>
        <p class="chip category">Post-Quantum Signatures</p>
        <p class="subtitle">
          Compact lattice signatures over NTRU lattices, with honest implementation caveats.
        </p>
        <div class="chip-row">
          <span class="chip">Falcon-512</span>
          <span class="chip">Falcon-1024</span>
          <span class="chip">NTRU Lattice</span>
          <span class="chip">Fast Fourier Sampling</span>
        </div>
        <fieldset class="paramset" aria-label="Falcon parameter set selector">
          <legend>Parameter set</legend>
          <label class="paramset-opt">
            <input type="radio" name="paramset" value="Falcon-512" ${state.parameterSetName === 'Falcon-512' ? 'checked' : ''} />
            <span>Falcon-512 <small>(targets NIST L1, n=512, 666 B padded)</small></span>
          </label>
          <label class="paramset-opt">
            <input type="radio" name="paramset" value="Falcon-1024" ${state.parameterSetName === 'Falcon-1024' ? 'checked' : ''} />
            <span>Falcon-1024 <small>(targets NIST L5, n=1024, 1280 B padded)</small></span>
          </label>
        </fieldset>
        <div class="hero-actions">
          <button id="tour-btn" class="btn" type="button" aria-label="Walk me through it: start the guided tour">▶ Walk me through it</button>
          <a class="badge" href="https://github.com/systemslibrarian/crypto-lab-falcon-seal" target="_blank" rel="noreferrer" aria-label="Open GitHub repository">GitHub</a>
          <span id="quiz-score" class="chip" role="status"></span>
        </div>
        <p class="small-note">
          Naming note: NIST will standardize this design as <strong>FN-DSA</strong> (FFT-over-NTRU-lattice Digital Signature Algorithm) in <strong>FIPS 206 (in development)</strong> — the same dual naming ML-DSA/Dilithium and SLH-DSA/SPHINCS+ went through. NIST's 2025–2026 reports and presentations describe a draft under development internally. As checked <strong>29 November 2026</strong>, however, NIST's public FIPS listing has no published FIPS 206 draft and its PQC project page still labels the document “in development.” FN-DSA is selected and named, but not yet a published standard.
        </p>
      </div>

${exhibitStripHtml()}

      <section class="panel" id="panel-1" aria-labelledby="p1-title">
        <h2 id="p1-title">Panel 1 — NTRU Lattice Primer</h2>
        <p id="lattice-signing-scope">
          Falcon works in polynomial rings of the form <strong>Z[x]/(x<sup>n</sup>&nbsp;+&nbsp;1)</strong>, where n = 512 or 1024.
          The signer samples a short vector that satisfies the relation set by the message hash.
          The two-dimensional exercise compares distances to a target to illustrate the geometry.
          The proof note below describes the separate security assumptions.
          <a href="https://falcon-sign.info/falcon.pdf#page=13">Falcon specification, §2.4</a>.
        </p>
        <p>
          <strong>Lattice basis and short vectors:</strong> an NTRU lattice encodes a secret short polynomial pair (f, g) such that <code>h = g · f⁻¹ mod (q, x<sup>n</sup>+1)</code>. The public key h looks random, but the short basis is a trapdoor that enables efficient signing.
        </p>
        <p>
          <strong>Why the published encodings differ in size:</strong> ML-DSA (Dilithium) works over <em>module</em> lattices and encodes its challenge, response vector and hint; Falcon uses an <em>NTRU</em> trapdoor sampler (Fast Fourier Sampling, Ducas &amp; Prest 2016) and a different compressed signature representation. Their algebra, parameter targets and encodings all differ, so rejection sampling alone does not explain the byte gap. For example, a Falcon-512 padded signature is 666 B and an ML-DSA-44 signature is 2 420 B; the comparison table below shows the exact category mismatch.
        </p>
        <p>
          Falcon v1.2 specifies <strong>Falcon-512</strong> (targets NIST Level 1, n=512) and <strong>Falcon-1024</strong> (targets NIST Level 5, n=1024). Both use q = 12289. Their padded signatures have fixed lengths. Compressed signatures vary in size.
        </p>
        <h3>Try the trapdoor yourself</h3>
        <p>
          This picture models signing as a <em>closest-vector</em> task: hash the message to a target point, then use a basis to find a nearby lattice point. Place a target below and round its coordinates with each basis. In this two-dimensional illustration the exact closest point can be enumerated, so the private and public Babai results can be compared directly. Real Falcon instead uses randomized Gaussian sampling with the completed trapdoor basis; this picture illustrates basis quality. Its exact two-dimensional result is not a proof of exact high-dimensional nearest-point solving or of Falcon’s security.
        </p>
        <div id="lattice-controls">
          ${latticeControls()}
        </div>
        <div id="lattice-viz" class="viz" role="group" tabindex="0" aria-label="Lattice visualization">
          ${lattice.svg}
          <p id="lattice-evidence" class="small-note" aria-live="polite" aria-atomic="true">${lattice.caption}</p>
        </div>
        ${renderQuiz(quizzes['signature-size'])}
      </section>

      <section class="panel" id="panel-2" aria-labelledby="p2-title">
        <h2 id="p2-title">Panel 2 — Falcon Key Generation</h2>
        <p class="warning" role="note" aria-label="Disclosure note">
          <strong>Illustrative — not production Falcon.</strong> This demo computes a <em>real</em> NTRU public key <code>h = g · f⁻¹ mod (q, x<sup>n</sup>+1)</code> via negacyclic NTT. The signing flow here, however, does not merely swap in an educational sampler — it does not use the trapdoor at all. This keygen stops at (f, g, h) and never computes or retains the completing pair (F, G) by solving f·G − g·F = q at these parameters, and Panel 3's signer never reads (f, g). That is an implementation omission, not a claim that a valid completion cannot exist. See the warnings there — and see <a href="#panel-7">Panel 7</a>, which does solve that equation and does sign with the trapdoor, at n = 8 instead of 512.
        </p>
        <p><strong>Private key:</strong> this panel samples a short ternary polynomial pair (f, g). Real Falcon samples its own (f, g) distribution and solves for (F, G) to complete the NTRU basis. The reference Falcon-1024 code in Panel 6 performs that full key generation.</p>
        <p><strong>Public key:</strong> h = g · f⁻¹ mod q in the ring R<sub>q</sub> = Z<sub>q</sub>[x]/(x<sup>n</sup>+1). Computed here via NTT-based polynomial inversion (q = 12289 is NTT-friendly: q−1 = 12288 is divisible by 2n for both n=512 and n=1024). This part is real.</p>
        <p><strong>Trapdoor:</strong> in Falcon, the short basis enables Gram-Schmidt orthogonalization (as an LDL tree over the ring, using sufficiently precise arithmetic), which is what makes randomized Fast Fourier Sampling possible during signing. Reference implementations use floating point; fixed-point alternatives also exist. Panels 1–3 have only an integer NTT mod q, which does not supply either sampler. <a href="#panel-7">Panel 7</a> takes the other route: it drops to n = 8, solves the NTRU equation exactly in BigInt arithmetic for the completion (F, G), and signs by Babai round-off against the full basis — a real trapdoor, and a real dependence on the private key, with round-off standing in for Fast Fourier Sampling and labelled as such.</p>
        <p id="ffo-boundary" class="small-note"><strong>What the FFO citation proves:</strong> Ducas–Prest gives the structured orthogonalization and nearest-plane algorithms and their arithmetic-operation complexity. The paper explicitly assumes unit-cost real arithmetic and does not study floating-point approximation or numerical stability. It therefore does not by itself prove Falcon's precision budget, constant-time behavior, or side-channel resistance.</p>
        <p id="exact-signer-gap" class="small-note"><strong>Exact-signer proof gap — 8 December 2026.</strong> Garg's audit notes that the security proofs for lattice signatures assume an exact signer, whereas the sampler Falcon's specification prescribes "already approximates the one the proof analyzes," even with exact arithmetic. Composing every approximation for Falcon-512 at 2<sup>64</sup> signing queries, the paper reports 0.90 bits of approximation loss for its fixed-point parameters, with 93 fractional bits on stored twiddle factors (Table 4). Its separate security accounting (Table 1) lists 4.19 bits of sampler loss and 3.5 bits of public-key uniformity loss, retaining about 112.3 bits under the model. The author also proposes a replacement for the specified one-dimensional Gaussian's acceptance step. This is an analysis of a gap in the proof, not a forgery, and not an adopted precision requirement; it is separate from the physical side-channel results in Panel 5 and from this lab's synthetic sampler. <a href="https://opencryptology.org/2026/3113.pdf" target="_blank" rel="noopener">Garg, It Works in Practice, But Does It Work in Theory?, ePrint 2026/3113</a> (theoretical preprint · bounds conditional on the stated query budget).</p>
        <p>Research update, 12 October 2026: <a href="https://eprint.iacr.org/2026/2431" target="_blank" rel="noreferrer">Halmans, Kumar and Güneysu, <em>Flying, Not Floating</em></a>, report fixed-point Falcon-512/1024 signing on Cortex-M4. This preprint explores precision and memory tradeoffs; it is not independent side-channel assurance or a final FN-DSA standard. This demo does not implement that signer.</p>

        <div class="key-size-table" role="group" tabindex="0" aria-label="Key and signature size comparison">
          <table>
            <caption>Key and signature sizes (published values)</caption>
            <thead>
              <tr><th>Parameter set</th><th>Public key (B)</th><th>Private key (B)</th><th>Signature (B)</th></tr>
            </thead>
            <tbody>
              <tr><th scope="row">Falcon-512</th><td>897</td><td>1 281</td><td>666 padded<sup>†</sup></td></tr>
              <tr><th scope="row">Falcon-1024</th><td>1 793</td><td>2 305</td><td>1 280 padded<sup>†</sup></td></tr>
              <tr><th scope="row">ML-DSA-44</th><td>1 312</td><td>2 560</td><td>2 420</td></tr>
              <tr><th scope="row">SLH-DSA-128s</th><td>32</td><td>64</td><td>7 856</td></tr>
            </tbody>
          </table>
          <p class="small-note">† ${FALCON_SIG_FOOTNOTE}</p>
        </div>

        <div class="actions">
          <button id="keygen-btn" class="btn" type="button" aria-label="Generate ${set.name} keypair">Generate ${set.name} keypair</button>
          <span class="status-chip">Selected by NIST — FIPS 206 (FN-DSA) in development, alternate to ML-DSA</span>
        </div>
        <div id="key-info" class="output" aria-live="polite"></div>
        ${renderQuiz(quizzes.q2)}
      </section>

      <section class="panel" id="panel-3" aria-labelledby="p3-title">
        <h2 id="p3-title">Panel 3 — Illustrative Signing and Verification</h2>
        <form id="sign-form" class="form" aria-label="Sign and verify form">
          <label for="message-input">Message</label>
          <textarea id="message-input" rows="5" aria-label="Message to sign" aria-describedby="message-sharing-note"></textarea>
          <div class="actions">
            <button id="sign-btn" class="btn" type="submit" aria-label="Sign message with illustrative Falcon flow">Sign</button>
            <button id="verify-btn" class="btn alt" type="button" aria-label="Verify current signature">Verify</button>
            <button id="tamper-btn" class="btn alt" type="button" aria-label="Tamper test: tamper the message and verify it fails">Tamper test</button>
            <button id="copy-btn" class="btn alt" type="button" aria-label="Copy as JSON: the signature">Copy as JSON</button>
            <button id="share-btn" class="btn alt" type="button" aria-label="Copy share link: a shareable link that preloads this message">Copy share link</button>
          </div>
        </form>
        <p class="small-note" id="message-sharing-note">Illustrative Sign needs at least one non-whitespace character. The WebAssembly signer in Panel 6 accepts a zero-byte message. The message field represents line breaks as LF. Both copy options include the message text. Share only fictional classroom examples.</p>
        <p id="copy-info" class="output" role="status" aria-live="polite"></p>
        <p>
          <strong>In real Falcon:</strong> the signer hashes the message with a fresh nonce into a challenge polynomial c whose every coefficient is uniform mod q — HashToPoint, spec v1.2 §3.7 Algorithm 3; it is <em>not</em> sparse, and the weight-40 ±1 c this demo draws is a demo choice — and then uses the trapdoor basis (f, g, F, G) to sample a <em>short</em> pair (s₁, s₂) that satisfies the fixed equation s₁ + s₂·h = c. The challenge dictates what s must satisfy; finding a short solution to it without the trapdoor is the hard lattice problem.
        </p>
        <p class="warning" role="note" aria-label="Signing fidelity warning">
          <strong>In this demo, signing does not do that.</strong> <code>signFalconIllustrative</code> samples s from a centred Gaussian and loops only until ‖s‖² falls under the bound — c is not an input to the sampler, and the private key (f, g) is never read. The message is bound afterwards, by publishing the digest of u = h·s − c. A passing classroom verdict establishes that the digest matched and the vector was short. It gives no evidence that a private key was involved. The <strong>Forge like a pro</strong> button in the Forgery playground proves it. This is not fixable by editing the sampler alone: this build's keygen produces only (f, g, h), never computes the completion (F, G), and has no fast-Fourier sampler over a completed basis.
        </p>
        <p>
          <strong>What the verifier actually does here:</strong> (1) re-derive c from message + nonce + h, (2) recompute u = h·s − c and check its digest matches the one in the signature, and (3) <em>check ‖s‖² is at most the rejection bound</em>. Both checks must pass. If you change only the message, the recomputed digest can fail while the norm stays the same because the stored vector <code>s</code> is unchanged. In <a href="https://falcon-sign.info/falcon.pdf#page=45">Falcon v1.2 §3.10</a>, the verifier reconstructs <code>s₁ = c − s₂·h</code> from the message-derived challenge and measures the norm of the pair <code>(s₁, s₂)</code>.
        </p>
        <p class="warning" role="note" aria-label="Implementation warning">
          <strong>Implementation warning:</strong> the Gaussian sampler <em>must</em> be constant-time in production — see Panel 5 for an interactive demonstration of why.
        </p>
        <div id="sign-info" class="output mono" aria-live="polite"></div>
        <div id="attempts-info" class="output"></div>
        <div id="challenge-info" class="output"></div>
        <div id="verify-info" class="output" aria-live="assertive"></div>

        <h3>Forgery playground</h3>
        <p>
          In real Falcon, a signature must be a <strong>short</strong> vector that <strong>satisfies the verification equation</strong> s₁ + s₂·h = c — and finding a short solution without the trapdoor is the hard lattice problem. The playground below checks an illustrative digest and a norm. Its results apply to the classroom model. Panel 6 runs genuine Falcon-1024 verification.
        </p>
        <div class="actions">
          <button id="forge-btn" class="btn alt" type="button" aria-label="Try to forge (random s): attempt a forgery with a random signature vector">Try to forge (random s)</button>
          <button id="flip-btn" class="btn alt" type="button" aria-label="Flip one coefficient of s: of the current signature, then re-verify">Flip one coefficient of s</button>
          <button id="forge-pro-btn" class="btn alt" type="button" aria-label="Forge like a pro (short s): forge with a short Gaussian vector and expose the toy scheme's weakness">Forge like a pro (short s)</button>
        </div>
        <div id="forge-info" class="output" aria-live="polite"></div>

        <h3>Verify a pasted signature</h3>
        <details class="paste-details">
          <summary>Paste a signature JSON from “Copy as JSON” (yours, or someone else’s)</summary>
          <p class="small-note" id="paste-guide">
            The export contains the message, nonce, full vector s, and the bundled public key h. Paste the full classroom export. The checks compare its contents with the bundled key.
          </p>
          <textarea id="paste-input" rows="6" aria-label="Signature JSON to verify" aria-describedby="paste-guide" placeholder='{"scheme":"Falcon-512", ...}'></textarea>
          <div class="actions">
            <button id="paste-verify-btn" class="btn alt" type="button" aria-label="Verify pasted signature: the pasted signature JSON">Verify pasted signature</button>
          </div>
          <div id="paste-info" class="output" aria-live="polite"></div>
        </details>
        ${renderQuiz(quizzes.q3)}
      </section>

      <section class="panel" id="panel-4" aria-labelledby="p4-title">
        <h2 id="p4-title">Panel 4 — Falcon vs ML-DSA vs SLH-DSA</h2>
        <p class="small-note">
          Sizes come from the Falcon v1.2 submission and the final FIPS 204 and 205 standards. Falcon timing cells report the reference implementation in <a href="https://falcon-sign.info/falcon.pdf#page=61">Falcon v1.2 §4.5</a>, measured on an Intel Core i5-8259U at 2.3 GHz with TurboBoost disabled. Sign and verify times are converted from operations per second. A dash means no timing is reported for that scheme. Comparing their speeds requires measurements under comparable conditions.
        </p>
        <div class="chip-row">
          <span class="status-chip">Falcon — smallest signatures, highest implementation care</span>
          <span class="status-chip">ML-DSA — balanced performance and simpler implementation</span>
          <span class="status-chip">SLH-DSA — conservative hash-based, no lattice assumptions</span>
        </div>

        <h3>Your message vs each scheme's signature</h3>
        <p class="small-note">Edit the message above in Panel 3 to see how the ratio shifts. Short messages amplify Falcon's advantage; long messages make all signatures look small.</p>
        <div id="vsize-block" class="vsize-block">${renderVisceralSize()}</div>

        <div class="table-wrap" role="group" tabindex="0" aria-label="Security and performance comparison table">
          <table>
            <caption>Smallest parameter set of each scheme &mdash; note the NIST categories differ</caption>
            <thead>
              <tr>
                <th>Set</th>
                <th>NIST category</th>
                <th>PK (B)</th>
                <th>Sig (B)</th>
                <th>Keygen (ms)</th>
                <th>Sign (ms)</th>
                <th>Verify (ms)</th>
                <th>Assumption</th>
                <th>Complexity</th>
              </tr>
            </thead>
            <tbody>${tableRows(comparisonRowsLevel1)}</tbody>
          </table>
          <p class="small-note">† ${FALCON_SIG_FOOTNOTE}</p>
          <p class="small-note">These are the smallest parameter sets in the Falcon submission and the final ML-DSA and SLH-DSA standards. Falcon-512 and SLH-DSA-128s target NIST category 1. The smallest ML-DSA set, ML-DSA-44, targets category 2 (FIPS 204). ML-DSA has no category-1 set.</p>
          <p class="small-note"><strong>Scope of this classroom comparison:</strong> it establishes the cited sizes and each set's stated NIST category. It is not an end-to-end benchmark, a proof that implementations meet those categories, or a demonstration of side-channel resistance.</p>
        </div>
        <div class="table-wrap" role="group" tabindex="0" aria-label="Level 5 comparison table">
          <table>
            <caption>NIST Category 5 sets</caption>
            <thead>
              <tr>
                <th>Set</th>
                <th>NIST category</th>
                <th>PK (B)</th>
                <th>Sig (B)</th>
                <th>Keygen (ms)</th>
                <th>Sign (ms)</th>
                <th>Verify (ms)</th>
                <th>Assumption</th>
                <th>Complexity</th>
              </tr>
            </thead>
            <tbody>${tableRows(comparisonRowsLevel5)}</tbody>
          </table>
          <p class="small-note">† ${FALCON_SIG_FOOTNOTE}</p>
        </div>
        <div class="bars">
          ${renderComparisonBars()}
        </div>
        <p class="warning">
          <strong>Security assumption contrast:</strong> Falcon relies on the NTRU lattice hardness (SIS-type problems in the NTRU ring). ML-DSA relies on module lattice hardness (Module-LWE / Module-SIS). SLH-DSA relies only on hash function security — no lattice assumptions at all.
        </p>
        <p id="falcon-proof-scope" class="warning" role="note"><strong>Falcon proof boundary — checked 29 November 2026.</strong> Fouque et al. explain that the original GPV-style proof does not carry over to legacy Falcon as claimed. Their random-oracle proof is for the conservatively modified <strong>Falcon+</strong> design incorporated into the forthcoming standard: UF-CMA is tied to multi-target R-ISIS and SUF-CMA also to R-SPISIS, conditionally assuming those tailored problems are as hard as SIS. Under that assumption, the paper reports 113 bits for Falcon+-512 with at most 2<sup>64</sup> signing queries, 119 bits with 2<sup>58</sup>, and 256 bits for Falcon+-1024. These are conditional proof bounds, not measurements of this lesson. <a href="https://eprint.iacr.org/2024/1769" target="_blank" rel="noopener">A Closer Look at Falcon, ePrint 2024/1769</a>.</p>
        <p class="warning">
          <strong>Implementation complexity:</strong> Falcon uses a discrete Gaussian sampler whose timing needs careful evaluation. ML-DSA uses a different sampling and rejection procedure. SLH-DSA uses hashing and a hypertree in place of a Gaussian sampler. Each implementation needs its own timing assessment.
        </p>
        ${renderQuiz(quizzes.q4)}
      </section>

      <section class="panel" id="panel-5" aria-labelledby="p5-title">
        <h2 id="p5-title">Panel 5 — Side-Channels, Use Cases, and Warnings</h2>

        <h3>Side-channel timing lab <span class="fidelity-tag">Model — no clock is read</span></h3>
        <p class="warning" role="note" aria-label="Timing lab fidelity warning">
          <strong>Every nanosecond figure in this lab is computed, not measured.</strong> <code>simulateSamplerTimings</code> assigns each draw
          <code>nanos = 820 + (|sample| + 1) × 70 + jitter</code> in leaky mode and a flat <code>820 + 9 × 70 + jitter</code> in constant-time mode.
          The comparison uses the same sample magnitudes that generated the synthetic numbers. The leaky formula builds in a dependence on these
          magnitudes and the constant-time formula omits it. The chart illustrates that difference. No sampler runtime or browser timer resolution
          is measured, and a flat chart gives no assurance about a real implementation.
        </p>
        <p id="sampler-timing-scope">
          Secret-dependent execution time can leak information about a signing implementation. The model above deliberately assigns longer times to larger sample magnitudes. What real timings reveal depends on the implementation and the measurement setup. The plotted dependence does not establish coefficient or key recovery.
          See <a href="https://falcon-sign.info/falcon.pdf#page=20">Falcon v1.2, §2.7.2</a> for the sampler implementation and side-channel discussion.
        </p>
        <p class="warning" role="note"><strong>Separate physical result (September 22, 2026):</strong> <a href="https://eprint.iacr.org/2026/2124" target="_blank" rel="noopener">Zhou et al., ePrint 2026/2124</a> report power-trace key recovery against PQClean Falcon signing on ARM Cortex-M4 through conversion leakage in Fast Fourier Sampling. This panel models timing only; its constant-time option is not a power-leakage countermeasure or a reproduction of that preprint.</p>
        <p id="single-trace-expansion" class="warning" role="note"><strong>Single-target-trace key-expansion leakage — revised 29 November 2026.</strong> Li, Ma, Dou and Guo report complete key recovery from one <em>target</em> power trace on PQClean Falcon-512 <code>sign_dyn</code> on ARM Cortex-M4 at -O0, -Os and -O3. This is a <strong>profiled attack</strong>: a controlled clone with attacker-chosen keys and inputs supplies offline training traces before the one trace from the unknown target key. In their separate optimized assembly experiment, ten target traces recovered 53 of 100 test keys. The leakage occurs during secret-key expansion, before Gaussian sampling. These measured results require physical power observation of the evaluated implementations; they do not establish a mathematical break of Falcon or FN-DSA, or a vulnerability in this browser build. This lab does not reproduce the hardware attack. <a href="https://eprint.iacr.org/2025/2159" target="_blank" rel="noopener">One Fell Swoop, ePrint 2025/2159</a> (accepted to TCHES 2027; demonstrated result under a specific profiled attack model).</p>
        <p id="falcon-pare-research" class="warning" role="note"><strong>One target trace still needs profiling — 13 November 2026.</strong> Chen et al.'s FALCON-PARE preprint reports full Falcon-512 key recovery on STM32F407 after profiling on a controlled clone: the minimum tested budgets were 40 profiling traces at -O0 and 120 at -O3, followed by one target power trace. It combines NTT leakage with probabilities over the full valid coefficient range. Excluding rare but valid coefficients can rule out the correct key even when most individual coefficients fit the chosen range. This is a physical implementation result, not a mathematical break or a demonstrated vulnerability in this browser. Panel 5 does not reproduce the hardware attack. <a href="https://eprint.iacr.org/2026/2888" target="_blank" rel="noopener">FALCON-PARE, ePrint 2026/2888</a> (preprint; attack-model-conditional).</p>
        <p id="joint-sampler-leakage" class="warning" role="note"><strong>Combined sampler leakage — revised 29 November 2026.</strong> Kim et al. combine several Gaussian-sampler power leaks in a profiled <strong>Falcon-512 (n = 512)</strong> attack. The classifiers use <strong>five profiling keys</strong>, and known <strong>GPIO markers delimit each SamplerZ call</strong> in the target traces; an uninstrumented binary would also need autonomous call segmentation. On c-fn-dsa, the reported <strong>38 of 50 keys within 200 signatures</strong> is the best of <strong>four explored post-processing configurations</strong>, despite a constant-time CLZ conversion instruction. Protecting one operation does not protect every leakage channel. This preprint requires physical power measurements and profiling; it does not establish a mathematical break of Falcon or vulnerability of this browser build. Panel 5 models timing and does not reproduce the hardware experiment. <a href="https://eprint.iacr.org/2026/2656" target="_blank" rel="noopener">Falcon Key Recovery from Joint Sampler Leakages, ePrint 2026/2656</a> (received 27 October; approved 28 October 2026).</p>
        <p class="warning" role="note"><strong>Partial-masking caveat (published October 4, 2026):</strong> <a href="https://eprint.iacr.org/2026/2313" target="_blank" rel="noopener">Chen, ePrint 2026/2313</a> reports key recovery from share-recombination leakage in a Falcon implementation with masked preimage computation. The preprint evaluates chosen-message and filtered non-chosen-message attacks in the ELMO leakage simulator for ARM Cortex-M0: 98.3% success with 4,000 simulated traces, not hardware measurements or a general mathematical break of Falcon. A fully masked implementation prevents this particular attack; the paper also proposes a rejection-sampling countermeasure. This timing model does not reproduce that attack or evaluate masking or power resistance.</p>
        <p id="falcon-punch-verify" class="warning" role="note"><strong>Fault injection on verification — 8 December 2026.</strong> Billaud, Viandon and Cler report an electromagnetic fault-injection attack on Falcon/FN-DSA <em>signature verification</em>: on an STM32F446 running the FN-DSA implementation from pqm4, faulting one overflow-guard branch got invalid signatures accepted, without key recovery and without decapsulating the chip. They report the same vulnerable code pattern in other FN-DSA implementations, including the latest c-fn-dsa and its Go port, and propose a 64-bit norm accumulator as a countermeasure for the targeted code. This is a fault on verification, unlike the signing-side leakage above, and it is not a mathematical break of Falcon or FN-DSA: it requires physical access to the verifying device. This browser lab does not reproduce it. <a href="https://eprint.iacr.org/2026/3095" target="_blank" rel="noopener">Falcon Punch, ePrint 2026/3095</a> (preprint · demonstrated under a physical fault model).</p>
        <fieldset class="sampler-mode" aria-label="Sampler mode toggle">
          <legend>Simulated sampler</legend>
          <label class="paramset-opt">
            <input type="radio" name="sampler-mode" value="constant-time" ${state.samplerMode === 'constant-time' ? 'checked' : ''} />
            <span>Constant-time timing model</span>
          </label>
          <label class="paramset-opt">
            <input type="radio" name="sampler-mode" value="leaky" ${state.samplerMode === 'leaky' ? 'checked' : ''} />
            <span>Leaky (time ∝ |sample|)</span>
          </label>
        </fieldset>
        <div class="actions">
          <button id="sample-btn" class="btn alt" type="button" aria-label="Run 512 samples: simulated, charting their timings">Run 512 samples</button>
        </div>
        <div id="timing-viz" class="timing-viz" aria-live="polite">
          ${renderTimingHistogram([])}
        </div>
        <h3>Compare timing and sample magnitude</h3>
        <p>
          The histogram shows the synthetic timing values for the selected formula. The comparison below correlates those values with the sample magnitudes already known to the simulator. Try both modes to see how adding a magnitude-dependent term changes the model.
        </p>
        <div class="actions">
          <button id="attack-btn" class="btn alt" type="button">Compare 25,600 synthetic samples</button>
        </div>
        <div id="attack-viz" class="timing-viz" aria-live="polite">
          ${renderAttack()}
        </div>
        <p class="warning" role="note">
          <strong>References:</strong> Espitau, Fouque, Gérard &amp; Tibouchi, "Side-Channel Attacks on BLISS Lattice-Based Signatures" (ACM CCS 2017, ePrint 2017/505) — full key recovery from a single strongSwan signing execution via branch tracing, and from a single electromagnetic trace on an 8-bit microcontroller. Groot Bruinderink, Hülsing, Lange &amp; Yarom, "Flush, Gauss, and Reload" (CHES 2016, ePrint 2016/300) — the statistical variant modelled here, recovering a BLISS key from about 450 signatures with a perfect side-channel and under 3 500 in practice. Falcon spec §3.9.3 specifies its integer sampler SamplerZ as isochronous and notes that its comparisons must be realized in constant time for the scheme to resist timing attacks; production implementations have to preserve that.
        </p>

        <h3>When to choose each algorithm</h3>
        <ul aria-label="Use case list">
          <li><strong>Choose Falcon</strong> when bandwidth dominates: TLS certificate chains, constrained IoT links, blockchain transaction signatures, or any signature-heavy protocol where size matters.</li>
          <li><strong>Choose ML-DSA (Dilithium)</strong> when implementation simplicity, broad library support, and a simpler security proof are more important than raw signature size.</li>
          <li><strong>Choose SLH-DSA (SPHINCS+)</strong> for the most conservative security posture: hash-only assumptions, no lattice hardness dependency, and stateless operation.</li>
        </ul>

        <h3>Real-world deployments and standards</h3>
        <p>
          Falcon is under active consideration by ETSI for post-quantum TLS and certificate profiles. IoT standards bodies (IETF, GlobalPlatform) have noted Falcon's compact signatures as advantageous for constrained device firmware signing and secure boot chains.
        </p>

        <div class="links">
          <a class="badge" href="https://systemslibrarian.github.io/crypto-lab-dilithium-seal/" target="_blank" rel="noreferrer" aria-label="Open crypto-lab-dilithium-seal (ML-DSA comparison)">crypto-lab-dilithium-seal</a>
          <a class="badge" href="https://systemslibrarian.github.io/crypto-lab-sphincs-ledger/" target="_blank" rel="noreferrer" aria-label="Open crypto-lab-sphincs-ledger (SLH-DSA comparison)">crypto-lab-sphincs-ledger</a>
          <a class="badge" href="https://github.com/systemslibrarian/crypto-lab-kyber-vault" target="_blank" rel="noreferrer" aria-label="Open crypto-lab-kyber-vault">crypto-lab-kyber-vault</a>
          <a class="badge" href="https://github.com/systemslibrarian/crypto-compare" target="_blank" rel="noreferrer" aria-label="Open crypto-compare signatures category">crypto-compare — Signatures</a>
        </div>
        ${renderQuiz(quizzes.q5)}
      </section>

      <section class="panel" id="panel-6" aria-labelledby="p6-title">
        <h2 id="p6-title">Panel 6 — Run Real Falcon (WebAssembly)</h2>
        <p>
          Everything above is deliberately illustrative. This panel runs the <strong>reference Falcon-1024 implementation compiled to WebAssembly</strong>
          (<a href="https://github.com/cyph/pqcrypto.js" target="_blank" rel="noreferrer">falcon-crypto / pqcrypto.js</a>) on your machine:
          real key generation, real signing of your Panel 3 message, real verification, real byte counts and timings.
        </p>
        <div class="actions">
          <button id="real-falcon-btn" class="btn" type="button" aria-label="Run real Falcon-1024 on your message: keygen, sign and verify in WebAssembly">Run real Falcon-1024 on your message</button>
        </div>
        <div id="real-falcon-info" class="output" aria-live="polite"></div>
        <p class="small-note">
          PQClean's compressed Falcon-1024 signature is variable-length, with a maximum of 1,330 bytes in this build.
          The WebAssembly wrapper returns 1,332 bytes: a two-byte length prefix plus room for up to 1,330 compressed signature bytes.
          The prefix identifies the bytes that belong to the measured signature. Remaining space in the buffer is unused.
          Falcon-1024's fixed 1,280-byte padded format is a separate encoding
          (<a href="https://falcon-sign.info/falcon.pdf#page=51" target="_blank" rel="noreferrer">Falcon specification v1.2, §3.11.3 and Table 3.3</a>).
        </p>
      </section>

${trapdoorPanelHtml()}

      <section class="panel" aria-labelledby="refs-title">
        <h2 id="refs-title">References and Notes</h2>
        <ul>
          ${references.map((r) => `<li>${r}</li>`).join('')}
        </ul>
      </section>

    </div>
  `;

  bindEvents(root);
  markCurrentExhibit();
}

/**
 * The exhibit strip: a jump menu to the seven panels, in the shared lab layout
 * (number above a short title; the panels' own names without "Panel n —").
 */
const EXHIBITS: ReadonlyArray<readonly [id: string, title: string]> = [
  ['panel-1', 'NTRU Lattice Primer'],
  ['panel-2', 'Falcon Key Generation'],
  ['panel-3', 'Illustrative Signing and Verification'],
  ['panel-4', 'Falcon vs ML-DSA vs SLH-DSA'],
  ['panel-5', 'Side-Channels, Use Cases, and Warnings'],
  ['panel-6', 'Run Real Falcon (WebAssembly)'],
  ['panel-7', 'Real NTRU trapdoor at toy scale'],
];

function exhibitStripHtml(): string {
  const items = EXHIBITS.map(
    ([id, title], i) =>
      `<li><a class="exhibit-strip-item" href="#${id}"><span class="exhibit-strip-num" aria-hidden="true">${String(i + 1).padStart(2, '0')}</span> ${title}</a></li>`
  ).join('\n        ');
  return `      <nav class="exhibit-strip" aria-label="Exhibits">
      <ol role="list">
        ${items}
      </ol>
      </nav>`;
}

/**
 * Mark the strip link of the panel being read with aria-current: a panel is
 * current once its top reaches the line just under the sticky top bar. Above
 * the first panel nothing is marked.
 */
let currentExhibitListener: (() => void) | null = null;

function markCurrentExhibit(): void {
  // renderApp runs again when the parameter set changes; drop the listener
  // that watched the previous render's strip so only one stays attached.
  if (currentExhibitListener) window.removeEventListener('scroll', currentExhibitListener);
  const links = Array.from(document.querySelectorAll<HTMLAnchorElement>('nav.exhibit-strip a.exhibit-strip-item'));
  const panels = links.map((link) => document.getElementById(link.hash.slice(1)));
  const update = (): void => {
    let current = -1;
    panels.forEach((panel, i) => {
      if (panel && panel.getBoundingClientRect().top <= 100) current = i;
    });
    links.forEach((link, i) => {
      if (i === current) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    });
  };
  update();
  currentExhibitListener = update;
  window.addEventListener('scroll', update, { passive: true });
}

function setStatus(id: string, message: string, tone: 'ok' | 'warn' | 'bad' = 'ok'): void {
  const el = document.getElementById(id);
  if (!el) return;
  const prefix = tone === 'ok' ? '✅ ' : tone === 'warn' ? '⚠️ ' : '❌ ';
  el.textContent = prefix + message;
  el.classList.remove('ok', 'warn', 'bad');
  el.classList.add(tone);
}

function updateLatticeViz(): void {
  const grid = document.getElementById('lattice-svg');
  const evidence = document.getElementById('lattice-evidence');
  if (!grid || !evidence) return;
  const { svg, caption } = latticeView();
  // Focus stays with the keyboard grid and the existing live region announces the result.
  const next = document.createElement('template');
  next.innerHTML = svg;
  const updatedGrid = next.content.querySelector('svg');
  if (updatedGrid) grid.replaceChildren(...updatedGrid.childNodes);
  if (evidence.innerHTML !== caption) evidence.innerHTML = caption;
}

function updateVisceralSize(): void {
  const host = document.getElementById('vsize-block');
  if (host) host.innerHTML = renderVisceralSize();
}

function updateAttempts(result = state.signResult): void {
  const host = document.getElementById('attempts-info');
  if (host) host.innerHTML = renderAttempts(result);
}

function updateChallenge(): void {
  const host = document.getElementById('challenge-info');
  if (host) host.innerHTML = renderChallengeStrip();
}

function updateVerify(note?: string): void {
  const host = document.getElementById('verify-info');
  if (host) {
    host.innerHTML = state.verifyResult ? renderVerifyBlock(state.verifyResult, note) : '';
    host.classList.remove('ok', 'warn', 'bad');
    if (state.verifyResult) host.classList.add(state.verifyResult.overall ? 'ok' : 'bad');
  }
}

function updateAttack(): void {
  const host = document.getElementById('attack-viz');
  if (host) host.innerHTML = renderAttack();
}

function runHistogram(): void {
  const samples = simulateSamplerTimings(512, state.samplerMode);
  state.samplerHasRun = true;
  const host = document.getElementById('timing-viz');
  if (host) host.innerHTML = renderTimingHistogram(samples);
}

function applyQuizAnswer(root: ParentNode, quiz: Quiz, chosenIdx: number, save: boolean): void {
  const container = root.querySelector<HTMLElement>(`.quiz[data-quiz-id="${quiz.id}"]`);
  if (!container) return;
  let correct = false;
  container.querySelectorAll<HTMLButtonElement>('.quiz-option').forEach((b) => {
    b.disabled = true;
    if (b.dataset.correct === 'true') b.classList.add('quiz-correct');
    if (Number(b.dataset.idx) === chosenIdx) {
      if (b.dataset.correct === 'true') correct = true;
      else b.classList.add('quiz-wrong');
    }
  });
  const feedback = container.querySelector<HTMLElement>(`[data-quiz-feedback="${quiz.id}"]`);
  if (feedback) {
    feedback.innerHTML = `<strong>${correct ? '✅ Correct.' : '❌ Not quite.'}</strong> ${escapeHtml(quiz.explanation)}`;
    feedback.classList.remove('ok', 'bad');
    feedback.classList.add(correct ? 'ok' : 'bad');
  }
  if (save) saveQuizAnswer(quiz.id, { chosenIdx, correct });
  updateQuizScore();
}

function resetQuizDom(root: ParentNode): void {
  root.querySelectorAll<HTMLElement>('.quiz').forEach((container) => {
    container.querySelectorAll<HTMLButtonElement>('.quiz-option').forEach((b) => {
      b.disabled = false;
      b.classList.remove('quiz-correct', 'quiz-wrong');
    });
    const feedback = container.querySelector<HTMLElement>('.quiz-feedback');
    if (feedback) {
      feedback.innerHTML = '';
      feedback.classList.remove('ok', 'bad');
    }
  });
}

function updateQuizScore(): void {
  const host = document.getElementById('quiz-score');
  if (!host) return;
  const stored = loadQuizState();
  const ids = Object.keys(quizzes);
  const answered = ids.filter((id) => stored[id]);
  if (answered.length === 0) {
    host.innerHTML = `Quiz: 0/${ids.length} answered`;
    return;
  }
  const correct = answered.filter((id) => stored[id].correct).length;
  const firstWrong = ids.find((id) => stored[id] && !stored[id].correct);
  const perfect = correct === ids.length;
  host.innerHTML =
    `Quiz score: ${correct}/${ids.length}${perfect ? ' 🎉' : ''}` +
    (firstWrong ? ` · <button type="button" class="quiz-link" data-quiz-review="${firstWrong}">review</button>` : '') +
    ` · <button type="button" class="quiz-link" data-quiz-reset="true" aria-label="Reset quiz progress">reset</button>`;
}

function bindEvents(root: HTMLElement): void {
  const keygenBtn = root.querySelector<HTMLButtonElement>('#keygen-btn');
  const signForm = root.querySelector<HTMLFormElement>('#sign-form');
  const signBtn = root.querySelector<HTMLButtonElement>('#sign-btn');
  const verifyBtn = root.querySelector<HTMLButtonElement>('#verify-btn');
  const tamperBtn = root.querySelector<HTMLButtonElement>('#tamper-btn');
  const copyBtn = root.querySelector<HTMLButtonElement>('#copy-btn');
  const msgInput = root.querySelector<HTMLTextAreaElement>('#message-input');
  if (msgInput) msgInput.value = state.message;
  const sampleBtn = root.querySelector<HTMLButtonElement>('#sample-btn');

  let keyRevision = 0;
  let messageRevision = 0;
  let pasteRevision = 0;
  let verifyRevision = 0;
  const clearOutput = (id: string) => {
    const output = root.querySelector<HTMLElement>(id);
    if (output) {
      output.replaceChildren();
      output.classList.remove('ok', 'bad', 'warn');
    }
  };
  const clearSignature = () => {
    verifyRevision++;
    state.signedMessage = '';
    state.signResult = null;
    state.verifyResult = null;
    clearOutput('#sign-info');
    if (!state.copyPending) clearOutput('#copy-info');
    clearOutput('#forge-info');
    updateAttempts();
    updateChallenge();
    updateVerify();
    updateLatticeViz();
  };

  root.querySelectorAll<HTMLInputElement>('input[name="paramset"]').forEach((input) => {
    input.addEventListener('change', () => {
      const next = input.value as FalconParameterSetName;
      if (next === state.parameterSetName) return;
      const restoreFocus = input === document.activeElement;
      keyRevision++;
      messageRevision++;
      pasteRevision++;
      state.parameterSetName = next;
      state.keyPair = null;
      state.signResult = null;
      state.verifyResult = null;
      state.signedMessage = '';
      renderApp(root);
      if (restoreFocus) {
        root.querySelector<HTMLInputElement>('input[name="paramset"]:checked')?.focus({ preventScroll: true });
      }
    });
  });

  root.querySelectorAll<HTMLInputElement>('input[name="sampler-mode"]').forEach((input) => {
    input.addEventListener('change', () => {
      state.samplerMode = input.value as SamplerMode;
      state.attackState = null;
      updateAttack();
      if (state.samplerHasRun) runHistogram();
    });
  });

  root.querySelectorAll<HTMLInputElement>('input[name="lattice-basis"]').forEach((input) => {
    input.addEventListener('change', () => {
      state.latticeBasisMode = input.value as 'private' | 'public';
      updateLatticeViz();
    });
  });

  msgInput?.addEventListener('input', () => {
    messageRevision++;
    state.message = msgInput.value;
    clearSignature();
    clearOutput('#real-falcon-info');
    updateVisceralSize();
  });

  keygenBtn?.addEventListener('click', async () => {
    const revision = ++keyRevision;
    state.keyPair = null;
    clearSignature();
    keygenBtn.disabled = true;
    setStatus('key-info', `Generating ${state.parameterSetName} keypair (real NTRU inversion via NTT)…`, 'warn');
    try {
      const t0 = performance.now();
      const pair = await generateFalconKeyPair(currentSet());
      if (keyRevision !== revision) return;
      state.keyPair = pair;
      const ms = (performance.now() - t0).toFixed(1);
      const regenNote =
        state.keyPair.privateKey.regenerationsForInvertibility > 0
          ? ` Regenerated f ${state.keyPair.privateKey.regenerationsForInvertibility}× until invertible in R_q.`
          : ' f was invertible on first try.';
      // Report the spec figures as spec figures and the in-browser objects as
      // what they are. encodedSizeBytes is a published constant copied from the
      // parameter set, not a measurement of the keypair just generated — these
      // are Int16Array coefficient vectors, 2 bytes per coefficient, with none
      // of Falcon's key compression applied. Same pattern the sign handler uses
      // for "published sig size … (simulated payload …)".
      const measuredPubBytes = state.keyPair.publicKey.h.length * 2;
      const measuredPrivBytes = (state.keyPair.privateKey.f.length + state.keyPair.privateKey.g.length) * 2;
      setStatus(
        'key-info',
        `${state.parameterSetName} keypair ready in ${ms} ms. Published key sizes: public h ${state.keyPair.publicKey.encodedSizeBytes} B · encoded Falcon private key ${state.keyPair.privateKey.encodedSizeBytes} B. These are specification sizes. The encoded private key stores f, g and F, with G reconstructed when needed. What this build actually holds in memory is uncompressed Int16 coefficient vectors: h ${measuredPubBytes} B · (f, g) ${measuredPrivBytes} B.${regenNote} h was computed as g · f⁻¹ mod (q=${state.keyPair.publicKey.q}, x^${state.keyPair.publicKey.n}+1).`,
        'ok'
      );
      state.signResult = null;
      state.verifyResult = null;
      updateLatticeViz();
      updateAttempts();
      updateChallenge();
      updateVerify();
    } catch {
      if (revision === keyRevision) {
        setStatus('key-info', 'Key generation could not finish. Try generating a keypair again.', 'bad');
      }
    } finally {
      keygenBtn.disabled = false;
    }
  });

  signForm?.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (!signBtn || signBtn.getAttribute('aria-busy') === 'true') return;
    if (!state.keyPair) {
      setStatus('verify-info', 'Generate a keypair first.', 'warn');
      return;
    }
    const message = msgInput?.value ?? '';
    if (!message.trim()) {
      setStatus('verify-info', 'Illustrative Sign needs at least one non-whitespace character.', 'bad');
      return;
    }
    signBtn.setAttribute('aria-busy', 'true');
    signBtn.setAttribute('aria-disabled', 'true');
    const revision = messageRevision;
    const key = state.keyPair;
    state.message = message;
    clearSignature();
    setStatus('sign-info', `Signing with illustrative ${state.parameterSetName} flow…`, 'warn');
    try {
      const result = await signFalconIllustrative(message, key);
      if (revision !== messageRevision || key !== state.keyPair) return;
      if (result.finalSquaredNorm > result.rejectionBound) {
        updateAttempts(result);
        setStatus('sign-info', `No candidate met the classroom norm bound in ${result.attempts.length} attempts. No signature was issued. Try signing again.`, 'warn');
        return;
      }
      state.signedMessage = message;
      state.signResult = result;
      state.verifyResult = null;
      setStatus(
        'sign-info',
        `${result.signature.parameterSetName} · published sig size: ${result.signature.publishedSizeBytes} B (simulated payload ${result.signature.simulatedPayloadBytes} B). Final ‖s‖² = ${result.finalSquaredNorm} (demo bound ${result.rejectionBound}). ${result.attempts.length} attempt(s). ${summarizeSignature(result.signature)}`,
        'ok'
      );
      updateAttempts();
      updateChallenge();
      updateLatticeViz();
      updateVerify();
    } catch {
      if (revision === messageRevision && key === state.keyPair) {
        setStatus('sign-info', 'Signing could not finish. No signature was issued. Try signing again.', 'bad');
      }
    } finally {
      signBtn.removeAttribute('aria-busy');
      signBtn.removeAttribute('aria-disabled');
    }
  });

  const checkSignature = async (changed: boolean) => {
    const key = state.keyPair;
    const signed = state.signResult;
    if (!key || !signed) {
      setStatus('verify-info', 'Generate a keypair and sign before verifying.', 'warn');
      return;
    }
    const message = changed ? `${state.signedMessage} [tampered]` : msgInput?.value ?? '';
    const revision = ++verifyRevision;
    state.verifyResult = null;
    setStatus('verify-info', changed ? 'Checking the changed message…' : 'Checking the original message…', 'warn');
    try {
      const verdict = await verifyFalconIllustrative(message, signed.signature, key.publicKey);
      if (revision !== verifyRevision || signed !== state.signResult) return;
      state.verifyResult = verdict;
      updateVerify(changed
        ? 'Changed message check: this test keeps the same signature vector, so its norm stays the same.'
        : 'Original message check');
    } catch {
      if (revision !== verifyRevision || signed !== state.signResult) return;
      setStatus('verify-info', 'The classroom check could not finish. Try it again.', 'bad');
    }
  };
  verifyBtn?.addEventListener('click', () => { void checkSignature(false); });
  tamperBtn?.addEventListener('click', () => { void checkSignature(true); });

  const copyText = async (text: string): Promise<boolean> => {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      const focused = document.activeElement;
      const field = document.createElement('textarea');
      field.value = text;
      field.readOnly = true;
      field.style.cssText = 'position:fixed;inset-block-start:0;inset-inline-start:-9999px';
      document.body.appendChild(field);
      try {
        field.select();
        return document.execCommand('copy');
      } catch {
        return false;
      } finally {
        field.remove();
        if (focused instanceof HTMLElement && focused.isConnected) focused.focus();
      }
    }
  };

  const setCopyPending = (pending: boolean): void => {
    state.copyPending = pending;
    root.querySelectorAll('#copy-btn, #share-btn').forEach((button) => {
      if (pending) button.setAttribute('aria-disabled', 'true');
      else button.removeAttribute('aria-disabled');
    });
    if (pending) setStatus('copy-info', 'Copying…', 'warn');
  };
  if (state.copyPending) setCopyPending(true);

  const copyWithFeedback = async (text: string, isCurrent: () => boolean, label: string): Promise<void> => {
    setCopyPending(true);
    const copied = await copyText(text);
    setCopyPending(false);
    if (copied) {
      const current = isCurrent();
      setStatus('copy-info', current ? `${label} copied.` : `${label} for an earlier message copied.`, current ? 'ok' : 'warn');
    } else {
      setStatus('copy-info', `The browser blocked copying. ${label} was not copied.`, 'bad');
    }
  };

  copyBtn?.addEventListener('click', async () => {
    if (state.copyPending) return;
    const signed = state.signResult;
    if (!signed) {
      setStatus('copy-info', 'Sign a message first, then copy.', 'warn');
      return;
    }
    const json = signatureToJson(
      signed.signature,
      state.signedMessage,
      signed.rejectionBound,
      signed.finalSquaredNorm,
      state.keyPair?.publicKey
    );
    await copyWithFeedback(json, () => state.signResult === signed, 'Signature JSON');
  });

  const shareBtn = root.querySelector<HTMLButtonElement>('#share-btn');
  shareBtn?.addEventListener('click', async () => {
    if (state.copyPending) return;
    const message = msgInput?.value ?? state.message;
    const url = `${window.location.origin}${window.location.pathname}#m=${encodeShareMessage(message)}`;
    await copyWithFeedback(url, () => state.message === message, 'Share link');
  });

  sampleBtn?.addEventListener('click', () => {
    runHistogram();
  });

  // Lattice playground: click or drag to place the target, arrow keys to nudge it.
  const latticeViz = root.querySelector<HTMLElement>('#lattice-viz');
  const clampTarget = (x: number, y: number) => ({
    x: Math.max(-140, Math.min(140, Math.round(x))),
    y: Math.max(-140, Math.min(140, Math.round(y)))
  });
  const pointToLattice = (event: PointerEvent | MouseEvent) => {
    const svg = latticeViz?.querySelector('svg.lattice');
    if (!svg) return null;
    const rect = svg.getBoundingClientRect();
    if (rect.width === 0 || rect.height === 0) return null;
    const x = ((event.clientX - rect.left) / rect.width) * 300 - 150;
    const y = 150 - ((event.clientY - rect.top) / rect.height) * 300;
    return clampTarget(x, y);
  };
  let latticeDragging = false;
  latticeViz?.addEventListener('pointerdown', (event) => {
    if (!(event.target as Element).closest('svg.lattice')) return;
    const p = pointToLattice(event);
    if (!p) return;
    latticeDragging = true;
    state.latticeTarget = p;
    updateLatticeViz();
  });
  latticeViz?.addEventListener('pointermove', (event) => {
    if (!latticeDragging) return;
    const p = pointToLattice(event);
    if (!p) return;
    state.latticeTarget = p;
    updateLatticeViz();
  });
  for (const type of ['pointerup', 'pointercancel', 'pointerleave'] as const) {
    latticeViz?.addEventListener(type, () => {
      latticeDragging = false;
    });
  }
  latticeViz?.addEventListener('keydown', (event) => {
    const deltas: Record<string, [number, number]> = {
      ArrowLeft: [-4, 0],
      ArrowRight: [4, 0],
      ArrowUp: [0, 4],
      ArrowDown: [0, -4]
    };
    const delta = deltas[event.key];
    if (!delta) return;
    event.preventDefault();
    const current = state.latticeTarget ?? { x: 0, y: 0 };
    state.latticeTarget = clampTarget(current.x + delta[0], current.y + delta[1]);
    updateLatticeViz();
  });

  root.querySelector<HTMLButtonElement>('#lattice-random-btn')?.addEventListener('click', () => {
    const rand = new Int8Array(2);
    crypto.getRandomValues(rand);
    state.latticeTarget = {
      x: Math.round((rand[0] / 128) * 110),
      y: Math.round((rand[1] / 128) * 110)
    };
    updateLatticeViz();
  });

  root.querySelector<HTMLButtonElement>('#lattice-clear-btn')?.addEventListener('click', () => {
    state.latticeTarget = null;
    updateLatticeViz();
  });

  // Timing attack simulation.
  const attackBtn = root.querySelector<HTMLButtonElement>('#attack-btn');
  attackBtn?.addEventListener('click', () => {
    if (state.attackRunning) return;
    state.attackRunning = true;
    state.attackState = createAttackState(state.samplerMode);
    attackBtn.disabled = true;
    const totalRounds = 20;
    const step = () => {
      const attack = state.attackState;
      if (!attack) {
        state.attackRunning = false;
        attackBtn.disabled = false;
        return;
      }
      runAttackRound(attack, 10, 128);
      if (attack.rounds.length >= totalRounds) {
        attack.done = true;
        state.attackRunning = false;
        attackBtn.disabled = false;
      }
      updateAttack();
      if (!attack.done) setTimeout(step, 90);
    };
    step();
  });

  // Forgery playground.
  const forgeBtn = root.querySelector<HTMLButtonElement>('#forge-btn');
  forgeBtn?.addEventListener('click', async () => {
    if (!state.keyPair) {
      setStatus('forge-info', 'Generate a keypair first — the forger needs a public key to attack.', 'warn');
      return;
    }
    const message = msgInput?.value ?? state.message;
    forgeBtn.disabled = true;
    try {
      const forged = await forgeRandomSignature(message, state.keyPair.publicKey);
      const v = await verifyFalconIllustrative(message, forged.signature, state.keyPair.publicKey);
      const host = document.getElementById('forge-info');
      if (host) {
        host.classList.remove('ok', 'warn', 'bad');
        host.classList.add(v.overall ? 'ok' : 'bad');
        const factor = (v.observedSquaredNorm / v.rejectionBound).toFixed(1);
        host.innerHTML = renderVerifyBlock(
          v,
          `The forger picked a random s and computed the digest of h·s − c honestly — so the recompute check passes. But ‖s‖² = ${v.observedSquaredNorm} is ${factor}× over the demo bound ${v.rejectionBound}: rejected. That only shows a <em>careless</em> forger fails. Now try “Forge like a pro”, where the forger samples s the same way the signer does — because in this build the signer has no advantage over them.`
        );
      }
    } finally {
      forgeBtn.disabled = false;
    }
  });

  const forgeProBtn = root.querySelector<HTMLButtonElement>('#forge-pro-btn');
  forgeProBtn?.addEventListener('click', async () => {
    if (!state.keyPair) {
      setStatus('forge-info', 'Generate a keypair first — the forger needs a public key to attack.', 'warn');
      return;
    }
    const message = msgInput?.value ?? state.message;
    forgeProBtn.disabled = true;
    try {
      const forged = await forgeShortSignature(message, state.keyPair.publicKey);
      const v = await verifyFalconIllustrative(message, forged.signature, state.keyPair.publicKey);
      const host = document.getElementById('forge-info');
      if (host) {
        host.classList.remove('ok', 'warn', 'bad');
        host.classList.add('warn');
        host.innerHTML = renderVerifyBlock(
          v,
          v.overall
            ? `😱 <strong>It verified — and no private key was used.</strong> You found this demo's weak spot, and it is worse than "the forger got lucky": <code>forgeShortSignature</code> and <code>signFalconIllustrative</code> run the <em>same</em> sampling loop, because the signer never reads (f, g) either. The digest of h·s − c is stored <em>inside the signature</em>, so anyone who samples a short Gaussian s and computes that digest honestly passes both checks. The signer has no advantage over you. <strong>Real Falcon is immune:</strong> its verifier recomputes the challenge c and checks the fixed equation s₁ + s₂·h = c — the challenge dictates what s must satisfy, and finding a <em>short</em> solution to that equation without the trapdoor basis (f, g) is the SIS-style lattice problem believed hard even for quantum computers. This gap is exactly the distance between a teaching flow and FIPS 206 — and <a href="#panel-7">Panel 7</a> closes it at toy scale: there the verifier checks s₁ + s₂·h ≡ c, the same forgery satisfies that equation and is rejected on the norm, and even a signer handed a deliberately incomplete rank-n basis — the completion (F, G) withheld — measures no better than one holding nothing.`
            : 'The sampler happened to exceed the norm bound this time — try again.'
        );
      }
    } finally {
      forgeProBtn.disabled = false;
    }
  });

  const flipBtn = root.querySelector<HTMLButtonElement>('#flip-btn');
  flipBtn?.addEventListener('click', async () => {
    if (!state.keyPair || !state.signResult) {
      setStatus('forge-info', 'Create a classroom signature in Panel 3 before changing one of its coefficients.', 'warn');
      return;
    }
    const { signature, index } = flipSignatureCoefficient(state.signResult.signature);
    const v = await verifyFalconIllustrative(state.signedMessage, signature, state.keyPair.publicKey);
    const host = document.getElementById('forge-info');
    if (host) {
      host.classList.remove('ok', 'warn', 'bad');
      host.classList.add(v.overall ? 'ok' : 'bad');
      host.innerHTML = renderVerifyBlock(
        v,
        `Coefficient s[${index}] was nudged by ±1. The norm barely moved (${v.observedSquaredNorm} vs demo bound ${v.rejectionBound}), but h·s − c changed, so the digest no longer matches. A signature commits to the <em>exact</em> vector — shortness alone is not enough to survive tampering. Note it is also not enough to establish authorship: see “Forge like a pro”.`
      );
    }
  });

  // Paste-to-verify.
  const pasteInput = root.querySelector<HTMLTextAreaElement>('#paste-input');
  function setPasteInputError(message: string): void {
    setStatus('paste-info', message, 'bad');
    pasteInput?.setAttribute('aria-invalid', 'true');
    pasteInput?.setAttribute('aria-describedby', 'paste-guide paste-info');
    pasteInput?.focus();
  }
  pasteInput?.addEventListener('input', () => {
    pasteRevision++;
    clearOutput('#paste-info');
    pasteInput.removeAttribute('aria-invalid');
    pasteInput.setAttribute('aria-describedby', 'paste-guide');
  });
  root.querySelector<HTMLButtonElement>('#paste-verify-btn')?.addEventListener('click', async () => {
    const revision = ++pasteRevision;
    const raw = pasteInput?.value.trim() ?? '';
    if (!raw) {
      setPasteInputError('Paste a signature JSON first (use “Copy as JSON” after signing).');
      return;
    }
    let bundle: ReturnType<typeof parseSignatureJson>;
    try {
      bundle = parseSignatureJson(raw);
    } catch (err) {
      setPasteInputError(err instanceof Error ? err.message : 'Could not read the classroom JSON.');
      return;
    }
    setStatus('paste-info', 'Checking the pasted classroom bundle…', 'warn');
    try {
      const v = await verifyFalconIllustrative(bundle.message, bundle.signature, bundle.publicKey);
      const fingerprint = await publicKeyFingerprint(bundle.publicKey);
      if (revision !== pasteRevision) return;
      const host = document.getElementById('paste-info');
      if (host) {
        host.classList.remove('ok', 'warn', 'bad');
        host.classList.add(v.overall ? 'ok' : 'bad');
        const preview = bundle.message.length > 80 ? `${bundle.message.slice(0, 80)}…` : bundle.message;
        host.innerHTML = renderVerifyBlock(
          v,
          `Illustrative checks against the public key embedded in the JSON — key fingerprint <code class="mono">${fingerprint}</code> · message: “${escapeHtml(preview)}”. ${v.overall ? 'Both classroom checks passed. They do not establish who created the bundle or prove possession of a private key.' : 'The bundle failed at least one classroom check.'}`
        );
      }
    } catch {
      if (revision !== pasteRevision) return;
      setStatus('paste-info', 'The classroom check could not finish. Try verifying again.', 'bad');
    }
  });

  // Real Falcon (WASM).
  const realBtn = root.querySelector<HTMLButtonElement>('#real-falcon-btn');
  realBtn?.addEventListener('click', async () => {
    if (realBtn.getAttribute('aria-disabled') === 'true') return;
    const revision = messageRevision;
    const message = state.message;
    realBtn.setAttribute('aria-disabled', 'true');
    realBtn.setAttribute('aria-busy', 'true');
    setStatus('real-falcon-info', 'Loading the Falcon-1024 WebAssembly module and generating a real keypair (this is the slow, real thing)…');
    try {
      const run = await runRealFalcon(message);
      if (revision !== messageRevision) return;
      const host = document.getElementById('real-falcon-info');
      if (host) {
        const healthy = run.verified && !run.tamperedVerified;
        host.classList.remove('ok', 'warn', 'bad');
        host.classList.add(healthy ? 'ok' : 'bad');
        const illustrativeBytes = state.signResult?.signature.simulatedPayloadBytes;
        host.innerHTML = `
          <div class="table-wrap" role="group" tabindex="0" aria-label="Real Falcon-1024 measured run">
            <table>
              <caption>Real Falcon-1024 (reference implementation, WASM) — measured for your ${new TextEncoder().encode(message).length}-byte message</caption>
              <thead><tr><th>Step</th><th>Result</th><th>Time</th></tr></thead>
              <tbody>
                <tr><th scope="row">Key generation</th><td>public key ${run.publicKeyBytes} B · private key ${run.privateKeyBytes} B</td><td>${run.keygenMs.toFixed(1)} ms</td></tr>
                <tr><th scope="row">Sign your message</th><td>Compressed signature <strong data-testid="compressed-signature-bytes">${run.compressedSignatureBytes} B</strong> · wrapper buffer <span data-testid="signature-buffer-bytes">${run.signatureBytes} B</span> · first signature bytes <code class="mono">${run.signatureHexPreview}…</code></td><td>${run.signMs.toFixed(1)} ms</td></tr>
                <tr><th scope="row">Verify</th><td>${run.verified ? '✅ valid' : '❌ INVALID'}</td><td>${run.verifyMs.toFixed(1)} ms</td></tr>
                <tr><th scope="row">Verify tampered message</th><td>${run.tamperedVerified ? '❌ ACCEPTED (bad!)' : '✅ rejected, as it must be'}</td><td>—</td></tr>
              </tbody>
            </table>
          </div>
          <p class="small-note">
            Published Falcon-1024 sizes: public key 1,793 B · signature 1,280 B padded (spec v1.2 Table 3.3). This build emits the variable-length
            compressed format inside PQClean's 1,330-byte maximum buffer, and the ${run.signatureBytes} B measured above is that buffer plus the
            2-byte length prefix the <code>falcon-crypto</code> WASM wrapper adds.
            ${illustrativeBytes ? `Compare the illustrative flow's simulated payload above: ${illustrativeBytes} B — same order of magnitude, none of the constant-time engineering.` : 'Sign a message in Panel 3 to compare against the illustrative flow.'}
          </p>
        `;
      }
    } catch (err) {
      if (revision !== messageRevision) return;
      setStatus(
        'real-falcon-info',
        `Could not run the WASM build (${err instanceof Error ? err.message : 'unknown error'}). This can happen offline or in browsers without WebAssembly support.`,
        'warn'
      );
    } finally {
      realBtn.removeAttribute('aria-disabled');
      realBtn.removeAttribute('aria-busy');
    }
  });

  // Real trapdoor signing (Panel 7).
  wireTrapdoorPanel(root, () => state.message || 'Falcon');

  // Guided tour.
  root.querySelector<HTMLButtonElement>('#tour-btn')?.addEventListener('click', () => {
    const setLatticeMode = (mode: 'private' | 'public') => {
      state.latticeBasisMode = mode;
      root.querySelectorAll<HTMLInputElement>('input[name="lattice-basis"]').forEach((i) => {
        i.checked = i.value === mode;
      });
      updateLatticeViz();
    };
    startTour([
      {
        target: '#panel-1',
        title: 'The trapdoor is a short basis',
        body: 'This lattice consists of all integer combinations of the two basis vectors. Coefficients may be negative, zero, or positive. This two-dimensional illustration compares Babai rounding with two bases against an exactly enumerated closest point. We placed a random target. Compare the squared distances to see whether round-off found a closest point. A short basis can still miss. Real Falcon uses randomized trapdoor sampling in much higher dimension; this picture is not an exact Falcon solver.',
        action: () => {
          setLatticeMode('private');
          root.querySelector<HTMLButtonElement>('#lattice-random-btn')?.click();
        }
      },
      {
        target: '#panel-1',
        title: 'Same lattice, skewed basis',
        body: 'Now decode the same target with the public basis — long, skewed vectors that generate the exact same lattice. Babai rounding often misses in this picture. Real Falcon’s security claim is not established by extending this two-dimensional observation; its high-dimensional trapdoor sampler and stated lattice assumptions are separate.',
        action: () => setLatticeMode('public')
      },
      {
        target: '#panel-2',
        title: 'Key generation — for real',
        body: 'We just generated a keypair: short secret polynomials (f, g) and the public key h = g·f⁻¹ mod (q, xⁿ+1), computed with a real number-theoretic transform. The illustrated pair (f, g) is part of a trapdoor basis. This step stops before the NTRU solve that completes the basis.',
        action: () => root.querySelector<HTMLButtonElement>('#keygen-btn')?.click()
      },
      {
        target: '#panel-3',
        title: 'Sign: hash, then sample short (but not for c)',
        body: 'This panel hashes the message with a nonce to make a sparse challenge c. Its illustrative sampler ignores c and the private key, then publishes the digest of u = h·s − c. Panel 7 uses a completed toy basis and Babai round-off to obtain a short pair at n = 8. Panel 6 runs reference Falcon, which samples a short pair satisfying s₁ + s₂·h = c using its trapdoor basis.',
        action: () => root.querySelector<HTMLFormElement>('#sign-form')?.requestSubmit()
      },
      {
        target: '#panel-3',
        title: 'Verify: two checks, both required',
        body: 'The verifier recomputes the challenge from the message and checks (1) the digest of h·s − c matches and (2) ‖s‖² is under the bound. Falcon verifies a short solution to the fixed equation s₁ + s₂·h = c. Here the norm check establishes only the length of the vector.',
        action: () => root.querySelector<HTMLButtonElement>('#verify-btn')?.click()
      },
      {
        target: '#panel-3',
        title: 'Tamper detection',
        body: 'We just verified the same signature against a tampered message. The recomputed challenge changes, the digest no longer matches, and the classroom check rejects the change. This illustrates detection of the edited message. Identifying a signer requires a signature system that uses a private key.',
        action: () => root.querySelector<HTMLButtonElement>('#tamper-btn')?.click()
      },
      {
        target: '#panel-3',
        title: 'Why forgery fails (and where this demo cheats)',
        body: 'Compare the digest and norm verdicts for the sample shown here. Falcon’s trapdoor helps its signer efficiently find a short vector satisfying the challenge equation. The security of that construction depends on its assumptions and parameters.',
        action: () => root.querySelector<HTMLButtonElement>('#forge-btn')?.click()
      },
      {
        target: '#panel-5',
        title: 'Compare synthetic timing distributions',
        body: 'This histogram shows simulated timing values. The leaky formula depends on the sampled magnitude and the constant-time formula omits that dependency.',
        action: () => root.querySelector<HTMLButtonElement>('#sample-btn')?.click()
      },
      {
        target: '#panel-5',
        title: 'What the timing model establishes',
        body: 'The comparison uses synthetic timings and sample magnitudes known to the simulator. This illustrates a dependency deliberately built into the formula. Espitau et al. (2017) studied BLISS using branch tracing and electromagnetic measurements. The experiments cited in this lesson used separate implementations and equipment.',
        action: () => root.querySelector<HTMLButtonElement>('#attack-btn')?.click()
      },
      {
        target: '#panel-7',
        title: 'The completed toy trapdoor at n = 8',
        body: 'Panels 2–3 admitted their signer never reads the private key. This panel supplies what they lack: it samples (f, g), solves the NTRU equation f·G − g·F = q exactly for the completion (F, G) — shown coefficient by coefficient — and builds the full 2n-row trapdoor basis. Toy scale, stated plainly: n = 8 offers no security, and Babai round-off stands in for Falcon’s Gaussian sampler.',
        action: () => root.querySelector<HTMLButtonElement>('#td-keygen')?.click()
      },
      {
        target: '#panel-7',
        title: 'Sign with the trapdoor — the key is load-bearing',
        body: 'The toy signer uses its completed basis. Read the result below to see whether it found a short pair. If it did, the verifier reports the equation s₁ + s₂·h ≡ c (mod q) and the norm check separately.',
        action: () => root.querySelector<HTMLButtonElement>('#td-sign')?.click()
      },
      {
        target: '#panel-7',
        title: 'What the public-only trial shows',
        body: 'Read the two verdicts separately. The equation and norm bound are separate acceptance conditions. The result describes the sampled public-only attempts in this toy configuration. A claim of unforgeability requires separate evidence about the full scheme and its parameters.',
        action: () => root.querySelector<HTMLButtonElement>('#td-forge')?.click()
      },
      {
        target: '#panel-6',
        title: 'And this is the real thing',
        body: 'This panel runs the reference Falcon-1024 compiled to WebAssembly. It reports the measured signature length separately from the fixed 1,332-byte wrapper buffer. Its timings are from this browser run.',
        action: () => root.querySelector<HTMLButtonElement>('#real-falcon-btn')?.click()
      }
    ]);
  });

  // Quiz answering, restore, and score.
  root.querySelectorAll<HTMLButtonElement>('.quiz-option').forEach((btn) => {
    btn.addEventListener('click', () => {
      const quizId = btn.dataset.quiz;
      if (!quizId) return;
      const quiz = quizzes[quizId];
      if (!quiz) return;
      applyQuizAnswer(root, quiz, Number(btn.dataset.idx), true);
    });
  });

  const stored = loadQuizState();
  for (const [quizId, record] of Object.entries(stored)) {
    const quiz = quizzes[quizId];
    if (quiz) applyQuizAnswer(root, quiz, record.chosenIdx, false);
  }
  updateQuizScore();

  document.getElementById('quiz-score')?.addEventListener('click', (event) => {
    const target = event.target as HTMLElement;
    const reviewId = target.dataset.quizReview;
    if (reviewId) {
      const quizEl = root.querySelector<HTMLElement>(`.quiz[data-quiz-id="${reviewId}"]`);
      quizEl?.scrollIntoView({ behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'center' });
      return;
    }
    if (target.dataset.quizReset) {
      resetQuizState();
      resetQuizDom(root);
      updateQuizScore();
    }
  });
}
