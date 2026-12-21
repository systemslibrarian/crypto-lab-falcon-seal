import {
  FALCON_512_PARAMS,
  FALCON_1024_PARAMS,
  challengeFromHash,
  gaussianSamplePoly,
  normSquared,
  polySub,
  randomSmallPoly,
  type NtruParams,
  type Poly
} from './ntru';
import { getNttContext, polyInvNtt, polyMulNtt } from './ntt';

export type FalconParameterSetName = 'Falcon-512' | 'Falcon-1024';

export type FalconParameterSet = {
  name: FalconParameterSetName;
  params: NtruParams;
  publishedPublicKeyBytes: number;
  publishedPrivateKeyBytes: number;
  publishedSignatureBytes: number;
  /**
   * The standard deviation σ that Falcon samples SIGNATURES at, from the
   * specification's own parameter table (v1.2, Table 3.3). It differs between
   * the two sets -- 165.736617183 at n=512 and 168.388571447 at n=1024 -- so no
   * single figure covers both, and it is nothing like the σ = 1.2 this demo's
   * sampler uses. Not to be confused with σ_{f,g}, the much smaller deviation
   * the KEY polynomials are drawn at.
   */
  publishedSignatureSigma: number;
  /**
   * The bound this demo enforces. It is calibrated to this build's σ = 1.2
   * sampler so the rejection loop stays visible on screen, and it is NOT
   * Falcon's β². Anywhere it is shown to a learner it must be labelled as a
   * demo constant, with `publishedRejectionBoundSqNorm` alongside it.
   */
  rejectionBoundSqNorm: number;
  /** Falcon's actual ⌊β²⌋ for this parameter set, shown for contrast only. */
  publishedRejectionBoundSqNorm: number;
};

export const FALCON_512: FalconParameterSet = {
  name: 'Falcon-512',
  params: FALCON_512_PARAMS,
  publishedPublicKeyBytes: 897,
  publishedPrivateKeyBytes: 1281,
  publishedSignatureBytes: 666,
  publishedSignatureSigma: 165.736617183,
  // DEMO CONSTANT — not Falcon's bound. Tuned via scripts/verify-bounds.mjs
  // against the clamped σ=1.2 Box–Muller sampler (E[s_i²] ≈ 1.55) so that
  // ~67% of attempts are accepted at n=512, which keeps the on-screen rejection
  // loop at a legible 1–3 attempts. Falcon-512's real bound is ⌊β²⌋ = 34,034,726,
  // four to five orders of magnitude larger, because it applies to the pair
  // (s₁, s₂) over 2n coefficients drawn at σ ≈ 165.7 rather than to n
  // coefficients at σ = 1.2. See `publishedRejectionBoundSqNorm` below.
  rejectionBoundSqNorm: 800,
  publishedRejectionBoundSqNorm: 34034726
};

export const FALCON_1024: FalconParameterSet = {
  name: 'Falcon-1024',
  params: FALCON_1024_PARAMS,
  publishedPublicKeyBytes: 1793,
  publishedPrivateKeyBytes: 2305,
  publishedSignatureBytes: 1280,
  publishedSignatureSigma: 168.388571447,
  // DEMO CONSTANT, same story as Falcon-512 above. Falcon-1024's real bound is
  // ⌊β²⌋ = 70,265,242.
  rejectionBoundSqNorm: 1580,
  publishedRejectionBoundSqNorm: 70265242
};

export const PARAMETER_SETS: Record<FalconParameterSetName, FalconParameterSet> = {
  'Falcon-512': FALCON_512,
  'Falcon-1024': FALCON_1024
};

export type FalconKeyPair = {
  parameterSet: FalconParameterSet;
  publicKey: {
    h: Poly;
    n: number;
    q: number;
    encodedSizeBytes: number;
  };
  privateKey: {
    f: Poly;
    g: Poly;
    seedHex: string;
    encodedSizeBytes: number;
    regenerationsForInvertibility: number;
  };
};

export type SignAttempt = {
  attempt: number;
  squaredNorm: number;
  accepted: boolean;
};

export type FalconSignature = {
  mode: 'Illustrative - not production Falcon';
  parameterSetName: FalconParameterSetName;
  n: number;
  nonceHex: string;
  s: Int16Array;
  digestHex: string;
  challengePoly: Int16Array;
  hashHex: string;
  publishedSizeBytes: number;
  simulatedPayloadBytes: number;
};

export type SignResult = {
  signature: FalconSignature;
  attempts: SignAttempt[];
  rejectionBound: number;
  finalSquaredNorm: number;
};

export type VerifyResult = {
  normCheckOk: boolean;
  recomputeCheckOk: boolean;
  overall: boolean;
  observedSquaredNorm: number;
  rejectionBound: number;
};

function bytesToHex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest('SHA-256', bytes as ArrayBufferView<ArrayBuffer>);
  return new Uint8Array(digest);
}

async function expandHash(seed: Uint8Array, lengthBytes: number): Promise<Uint8Array> {
  const out = new Uint8Array(lengthBytes);
  let offset = 0;
  let counter = 0;
  while (offset < lengthBytes) {
    const input = concatBytes(seed, new Uint8Array([counter]));
    const block = new Uint8Array(await crypto.subtle.digest('SHA-256', input as ArrayBufferView<ArrayBuffer>));
    const toCopy = Math.min(block.length, lengthBytes - offset);
    out.set(block.slice(0, toCopy), offset);
    offset += toCopy;
    counter += 1;
  }
  return out;
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const len = parts.reduce((acc, p) => acc + p.length, 0);
  const out = new Uint8Array(len);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

function polyToBytes(p: Int16Array): Uint8Array {
  const out = new Uint8Array(p.length * 2);
  const view = new DataView(out.buffer);
  for (let i = 0; i < p.length; i += 1) {
    view.setInt16(i * 2, p[i], true);
  }
  return out;
}

function randomNonceHex(): string {
  const nonce = new Uint8Array(16);
  crypto.getRandomValues(nonce);
  return bytesToHex(nonce);
}

export async function generateFalconKeyPair(set: FalconParameterSet): Promise<FalconKeyPair> {
  const { n, q } = set.params;
  const ctx = getNttContext(n);

  let f: Poly = randomSmallPoly(n);
  let g: Poly = randomSmallPoly(n);
  let fInv = polyInvNtt(f, ctx);
  let regenerations = 0;
  while (fInv === null) {
    regenerations += 1;
    f = randomSmallPoly(n);
    g = randomSmallPoly(n);
    fInv = polyInvNtt(f, ctx);
    if (regenerations > 64) throw new Error('Failed to find invertible f after 64 attempts');
  }
  const h = polyMulNtt(g, fInv, ctx);

  const seed = new Uint8Array(32);
  crypto.getRandomValues(seed);

  return {
    parameterSet: set,
    publicKey: {
      h,
      n,
      q,
      encodedSizeBytes: set.publishedPublicKeyBytes
    },
    privateKey: {
      f,
      g,
      seedHex: bytesToHex(seed),
      encodedSizeBytes: set.publishedPrivateKeyBytes,
      regenerationsForInvertibility: regenerations
    }
  };
}

/**
 * Illustrative signing flow. READ THIS BEFORE BELIEVING ANY UI COPY ABOUT IT.
 *
 * This does NOT implement Falcon's trapdoor sampling, and it does not use the
 * private key at all. Despite taking a full `FalconKeyPair`, the only key
 * material it touches is `keyPair.publicKey.h` — `privateKey.f` and
 * `privateKey.g` are never read. The vector `s` is drawn from a centred
 * Gaussian and looped on `‖s‖²` alone; the challenge `c` is computed but is not
 * an input to the sampler, so `h·s` is nowhere near `c`. The message is bound
 * afterwards, by publishing the digest of `u = h·s − c` inside the signature.
 *
 * Consequence: this scheme is trivially forgeable, and deliberately so — see
 * `forgeShortSignature` below, which runs the identical sampling loop with no
 * private key and is accepted by `verifyFalconIllustrative`. The "Forge like a
 * pro" control in Panel 3 is wired to it, and `tests/falcon.test.ts` asserts
 * the forgery succeeds.
 *
 * Real Falcon signs by using the full trapdoor basis (f, g, F, G) to sample a
 * short (s₁, s₂) satisfying the fixed equation s₁ + s₂·h = c. None of that
 * happens at THESE parameters: `generateFalconKeyPair` produces only (f, g, h)
 * and never solves the NTRU equation f·G − g·F = q, so there is no (F, G) to
 * sample against; and fast-Fourier sampling additionally needs an LDL tree over
 * R = Z[x]/(xⁿ+1) with sufficiently precise real-number arithmetic. Reference
 * implementations use floating point; fixed-point alternatives exist (ePrint
 * 2026/2431). This module’s integer NTT mod q provides neither sampler.
 *
 * `src/trapdoor.ts` (Panel 7) takes the other trade. It drops n from 512 to 8,
 * solves f·G − g·F = q exactly in BigInt arithmetic for the completion (F, G),
 * and signs by Babai round-off against the full 2n-row basis, verifying with
 * Falcon's real equation s₁ + s₂·h ≡ c (mod q). That signer genuinely cannot
 * work without the private key, and the page measures the difference. So the
 * mechanism is no longer absent from this demo — it is absent from this
 * function, at these parameters, and the page now says which is which.
 *
 * What this flow does teach honestly: the hash-to-challenge step, the shape of a
 * rejection loop, the fact that verification is two independent checks, that
 * tampering breaks the recompute check, and — via the forge button — what it
 * looks like when a signature scheme's norm check is not tied to an equation.
 */
export async function signFalconIllustrative(message: string, keyPair: FalconKeyPair): Promise<SignResult> {
  const set = keyPair.parameterSet;
  const { n, q } = set.params;
  const ctx = getNttContext(n);

  const encoder = new TextEncoder();
  const msgBytes = encoder.encode(message);
  const nonceHex = randomNonceHex();
  const nonceBytes = hexToBytes(nonceHex);

  const hBytes = polyToBytes(keyPair.publicKey.h);
  const hashInput = concatBytes(msgBytes, nonceBytes, hBytes);
  const hashed = await sha256(hashInput);
  const expanded = await expandHash(hashed, 256);
  const c = challengeFromHash(expanded, n);

  const attempts: SignAttempt[] = [];
  let s = gaussianSamplePoly(n);
  let sqNorm = normSquared(s);
  let attemptNumber = 1;
  attempts.push({ attempt: attemptNumber, squaredNorm: sqNorm, accepted: sqNorm <= set.rejectionBoundSqNorm });

  while (sqNorm > set.rejectionBoundSqNorm && attemptNumber < 32) {
    s = gaussianSamplePoly(n);
    sqNorm = normSquared(s);
    attemptNumber += 1;
    attempts.push({ attempt: attemptNumber, squaredNorm: sqNorm, accepted: sqNorm <= set.rejectionBoundSqNorm });
  }

  // Bind signature to message via u = h·s - c so any tamper changes c (and digest).
  const hs = polyMulNtt(keyPair.publicKey.h, s, ctx);
  const u = polySub(hs, c, q);
  const digestHex = bytesToHex(await sha256(polyToBytes(u)));

  const simulatedPayloadBytes = 16 + s.length * 2 + 32;

  return {
    signature: {
      mode: 'Illustrative - not production Falcon',
      parameterSetName: set.name,
      n,
      nonceHex,
      s,
      digestHex,
      challengePoly: c,
      hashHex: bytesToHex(hashed),
      publishedSizeBytes: set.publishedSignatureBytes,
      simulatedPayloadBytes
    },
    attempts,
    rejectionBound: set.rejectionBoundSqNorm,
    finalSquaredNorm: sqNorm
  };
}

export async function verifyFalconIllustrative(
  message: string,
  signature: FalconSignature,
  publicKey: FalconKeyPair['publicKey']
): Promise<VerifyResult> {
  const set = PARAMETER_SETS[signature.parameterSetName];
  const { n, q } = set.params;
  const ctx = getNttContext(n);

  const observedSquaredNorm = normSquared(signature.s);
  const normCheckOk = observedSquaredNorm <= set.rejectionBoundSqNorm;

  const encoder = new TextEncoder();
  const msgBytes = encoder.encode(message);
  const nonceBytes = hexToBytes(signature.nonceHex);
  const hBytes = polyToBytes(publicKey.h);
  const hashInput = concatBytes(msgBytes, nonceBytes, hBytes);
  const hashed = await sha256(hashInput);
  const expanded = await expandHash(hashed, 256);
  const c = challengeFromHash(expanded, n);

  const hs = polyMulNtt(publicKey.h, signature.s, ctx);
  const u = polySub(hs, c, q);
  const digest = bytesToHex(await sha256(polyToBytes(u)));
  const recomputeCheckOk = digest === signature.digestHex;

  return {
    normCheckOk,
    recomputeCheckOk,
    overall: normCheckOk && recomputeCheckOk,
    observedSquaredNorm,
    rejectionBound: set.rejectionBoundSqNorm
  };
}

// A forger without the trapdoor CAN satisfy the hash equation — they pick any s
// and compute the digest of h·s − c honestly. What they cannot do is make s short.
// The result passes the recompute check and fails the norm check, which is the
// whole story of Falcon unforgeability in one signature.
export async function forgeRandomSignature(
  message: string,
  publicKey: FalconKeyPair['publicKey']
): Promise<SignResult> {
  const set = Object.values(PARAMETER_SETS).find((s) => s.params.n === publicKey.n) ?? FALCON_512;
  const { n, q } = set.params;
  const ctx = getNttContext(n);

  const encoder = new TextEncoder();
  const msgBytes = encoder.encode(message);
  const nonceHex = randomNonceHex();
  const nonceBytes = hexToBytes(nonceHex);

  const hBytes = polyToBytes(publicKey.h);
  const hashInput = concatBytes(msgBytes, nonceBytes, hBytes);
  const hashed = await sha256(hashInput);
  const expanded = await expandHash(hashed, 256);
  const c = challengeFromHash(expanded, n);

  // Uniform coefficients in [-8, 8]: E[s_i²] = 24, so ‖s‖² ≈ 24n — far over the bound.
  const s = new Int16Array(n);
  const rand = new Uint8Array(n);
  crypto.getRandomValues(rand);
  for (let i = 0; i < n; i += 1) {
    s[i] = (rand[i] % 17) - 8;
  }
  const sqNorm = normSquared(s);

  const hs = polyMulNtt(publicKey.h, s, ctx);
  const u = polySub(hs, c, q);
  const digestHex = bytesToHex(await sha256(polyToBytes(u)));

  return {
    signature: {
      mode: 'Illustrative - not production Falcon',
      parameterSetName: set.name,
      n,
      nonceHex,
      s,
      digestHex,
      challengePoly: c,
      hashHex: bytesToHex(hashed),
      publishedSizeBytes: set.publishedSignatureBytes,
      simulatedPayloadBytes: 16 + s.length * 2 + 32
    },
    attempts: [{ attempt: 1, squaredNorm: sqNorm, accepted: false }],
    rejectionBound: set.rejectionBoundSqNorm,
    finalSquaredNorm: sqNorm
  };
}

// The "pro" forger — and a deliberate teaching moment about this demo's limits.
// In this ILLUSTRATIVE scheme the digest of h·s − c is stored inside the
// signature, so a forger who samples a short Gaussian s and computes that digest
// honestly passes BOTH checks. Note how literally "just like the signer" is
// meant: the sampling loop below is the same loop as in signFalconIllustrative,
// because that function does not read the private key either. The signer holds
// no advantage over this forger, which is the whole reason this control exists.
// Real Falcon is immune:
// its verification equation is s1 + s2·h = c — the challenge itself pins down
// what s must satisfy, and finding a SHORT solution to that equation without
// the trapdoor basis is the SIS-style lattice problem believed hard.
export async function forgeShortSignature(
  message: string,
  publicKey: FalconKeyPair['publicKey']
): Promise<SignResult> {
  const set = Object.values(PARAMETER_SETS).find((s) => s.params.n === publicKey.n) ?? FALCON_512;
  const { n, q } = set.params;
  const ctx = getNttContext(n);

  const encoder = new TextEncoder();
  const msgBytes = encoder.encode(message);
  const nonceHex = randomNonceHex();
  const nonceBytes = hexToBytes(nonceHex);

  const hBytes = polyToBytes(publicKey.h);
  const hashInput = concatBytes(msgBytes, nonceBytes, hBytes);
  const hashed = await sha256(hashInput);
  const expanded = await expandHash(hashed, 256);
  const c = challengeFromHash(expanded, n);

  const attempts: SignAttempt[] = [];
  let s = gaussianSamplePoly(n);
  let sqNorm = normSquared(s);
  let attemptNumber = 1;
  attempts.push({ attempt: attemptNumber, squaredNorm: sqNorm, accepted: sqNorm <= set.rejectionBoundSqNorm });
  while (sqNorm > set.rejectionBoundSqNorm && attemptNumber < 32) {
    s = gaussianSamplePoly(n);
    sqNorm = normSquared(s);
    attemptNumber += 1;
    attempts.push({ attempt: attemptNumber, squaredNorm: sqNorm, accepted: sqNorm <= set.rejectionBoundSqNorm });
  }

  const hs = polyMulNtt(publicKey.h, s, ctx);
  const u = polySub(hs, c, q);
  const digestHex = bytesToHex(await sha256(polyToBytes(u)));

  return {
    signature: {
      mode: 'Illustrative - not production Falcon',
      parameterSetName: set.name,
      n,
      nonceHex,
      s,
      digestHex,
      challengePoly: c,
      hashHex: bytesToHex(hashed),
      publishedSizeBytes: set.publishedSignatureBytes,
      simulatedPayloadBytes: 16 + s.length * 2 + 32
    },
    attempts,
    rejectionBound: set.rejectionBoundSqNorm,
    finalSquaredNorm: sqNorm
  };
}

// Flips one coefficient of s in a copy of the signature. The norm barely moves,
// but h·s − c changes, so the digest recompute check fails: signatures are bound
// to the exact vector, not just to "a short vector".
export function flipSignatureCoefficient(signature: FalconSignature): { signature: FalconSignature; index: number } {
  const s = new Int16Array(signature.s);
  const idx = new Uint16Array(1);
  crypto.getRandomValues(idx);
  const index = idx[0] % s.length;
  s[index] = s[index] >= 8 ? s[index] - 1 : s[index] + 1;
  return { signature: { ...signature, s }, index };
}

export async function publicKeyFingerprint(publicKey: FalconKeyPair['publicKey']): Promise<string> {
  const digest = await sha256(polyToBytes(publicKey.h));
  return bytesToHex(digest).slice(0, 16);
}

export function summarizeSignature(signature: FalconSignature): string {
  const sPreview = Array.from(signature.s.slice(0, 16)).join(',');
  return `${signature.parameterSetName} · nonce=${signature.nonceHex.slice(0, 16)}… · s[0..15]=[${sPreview}] · digest=${signature.digestHex.slice(0, 32)}…`;
}

export function signatureToJson(
  signature: FalconSignature,
  message: string,
  rejectionBound: number,
  observedSquaredNorm: number,
  publicKey?: FalconKeyPair['publicKey']
): string {
  return JSON.stringify(
    {
      scheme: signature.parameterSetName,
      mode: signature.mode,
      message,
      nonceHex: signature.nonceHex,
      hashHex: signature.hashHex,
      digestHex: signature.digestHex,
      n: signature.n,
      q: publicKey?.q ?? PARAMETER_SETS[signature.parameterSetName].params.q,
      s: Array.from(signature.s),
      publicKeyH: publicKey ? Array.from(publicKey.h) : undefined,
      observedSquaredNorm,
      rejectionBound,
      publishedSizeBytes: signature.publishedSizeBytes,
      simulatedPayloadBytes: signature.simulatedPayloadBytes
    },
    null,
    2
  );
}

export type ParsedSignatureBundle = {
  signature: FalconSignature;
  publicKey: FalconKeyPair['publicKey'];
  message: string;
};

// Parses the JSON produced by signatureToJson (or hand-edited by a curious student)
// into a verifiable bundle. Throws with a human-readable message on any shape problem.
export function parseSignatureJson(json: string): ParsedSignatureBundle {
  let raw: unknown;
  try {
    raw = JSON.parse(json);
  } catch {
    throw new Error('Not valid JSON. Paste the exact output of "Copy as JSON".');
  }
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Paste a JSON object from “Copy as JSON”.');
  }
  const obj = raw as Record<string, unknown>;
  const scheme = obj.scheme;
  if (scheme !== 'Falcon-512' && scheme !== 'Falcon-1024') {
    throw new Error('Unknown scheme — expected Falcon-512 or Falcon-1024.');
  }
  const set = PARAMETER_SETS[scheme];
  const { n, q } = set.params;
  if (typeof obj.message !== 'string') throw new Error('Missing "message" field.');
  if (typeof obj.nonceHex !== 'string' || !/^[0-9a-f]{32}$/i.test(obj.nonceHex)) throw new Error('Missing or malformed "nonceHex" (expected 32 hex chars).');
  if (typeof obj.digestHex !== 'string' || !/^[0-9a-f]{64}$/i.test(obj.digestHex)) throw new Error('Missing or malformed "digestHex" (expected 64 hex chars).');
  if (!Array.isArray(obj.s) || obj.s.length !== n) throw new Error(`"s" must be an array of ${n} coefficients for ${scheme}.`);
  if (!Array.isArray(obj.publicKeyH) || obj.publicKeyH.length !== n) {
    throw new Error(`"publicKeyH" must be an array of ${n} coefficients — export was made without the public key.`);
  }
  const isInt16 = (value: unknown): value is number =>
    typeof value === 'number' && Number.isInteger(value) && value >= -32768 && value <= 32767;
  if (!obj.s.every(isInt16)) throw new Error('"s" must contain signed 16-bit integer coefficients.');
  if (!obj.publicKeyH.every(isInt16)) throw new Error('"publicKeyH" must contain signed 16-bit integer coefficients.');
  const s = Int16Array.from(obj.s);
  const h = Int16Array.from(obj.publicKeyH);
  return {
    signature: {
      mode: 'Illustrative - not production Falcon',
      parameterSetName: scheme,
      n,
      nonceHex: obj.nonceHex.toLowerCase(),
      s,
      digestHex: obj.digestHex.toLowerCase(),
      challengePoly: new Int16Array(n),
      hashHex: typeof obj.hashHex === 'string' ? obj.hashHex : '',
      publishedSizeBytes: set.publishedSignatureBytes,
      simulatedPayloadBytes: 16 + n * 2 + 32
    },
    publicKey: { h, n, q, encodedSizeBytes: set.publishedPublicKeyBytes },
    message: obj.message
  };
}
