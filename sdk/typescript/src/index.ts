/**
 * Qovenant Guard — TypeScript SDK (prototype).
 *
 * Deterministic, non-custodial, read-only, offline pre-sign policy gate.
 * Port of the Python core (qovenant_guard.py, qovenant_agent.py,
 * qovenant_frontier.py) with identical policy and scoring:
 *
 *   any critical finding        -> BLOCK, score at least 70
 *   otherwise score >= 20       -> WARN
 *   otherwise                   -> ALLOW_WITH_CAUTION
 *
 * It never connects a wallet, never asks for secrets, never signs, and
 * never declares anything "guaranteed safe". Scores are a transparent
 * heuristic, not a probability of loss.
 *
 * Zero dependencies. Written in the erasable-syntax subset of TypeScript
 * (no enum / namespace / parameter properties), so Node 24 can run it
 * directly via type stripping, without a build step.
 */

export type Severity = "info" | "warn" | "critical";
export type Level = "low" | "medium" | "high" | "critical";
export type Policy = "ALLOW_WITH_CAUTION" | "WARN" | "BLOCK";

export interface Finding {
  code: string;
  severity: Severity;
  points: number;
  message: string;
}

export interface Verdict {
  score: number;
  level: Level;
  policy: Policy;
  findings: Finding[];
  safeNextStep: string;
}

export interface Capabilities {
  wallet: false;
  sign: false;
  transfer: false;
  approve: false;
  network: false;
  secrets: false;
}

export type DecodedArg = string | boolean | bigint;

export interface Decoded {
  function: string;
  selector: string;
  args: Record<string, DecodedArg>;
  malformed: boolean;
  detail: string;
}

export interface AgentResult {
  decision: Policy;
  score: number;
  level: Level;
  decoded: Decoded;
  findings: Finding[];
  explanation: string;
  safeNextStep: string;
  capabilities: Capabilities;
}

export interface AnalyzeOptions {
  targetVerified?: boolean;
  known?: string | null;
  lang?: "en" | "id";
}

export interface StructuredVerdict {
  schema_version: "qovenant.verdict/1";
  decision: Policy;
  score: number;
  level: Level;
  reason_codes: string[];
  decoded: { function: string; selector: string };
  human_interrupt: boolean;
  checkpoint: {
    id: string;
    status: "awaiting_human" | "completed" | "closed_by_human";
    human_decision: string | null;
    executed: false;
  };
  capabilities: Capabilities;
  trace: { input_sha256: string; redacted: true };
  safe_next_step: string;
}

export const SCHEMA_VERSION = "qovenant.verdict/1";
export const MAX_UINT256: bigint = (1n << 256n) - 1n;

function capabilities(): Capabilities {
  return {
    wallet: false,
    sign: false,
    transfer: false,
    approve: false,
    network: false,
    secrets: false,
  };
}

/* ------------------------------------------------------------------ */
/* SHA-256 (pure, synchronous, no dependencies)                        */
/* ------------------------------------------------------------------ */

const SHA256_K: number[] = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
  0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

function rotr(x: number, n: number): number {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

/** SHA-256 of the UTF-8 encoding of `text`, as lowercase hex. */
export function sha256Hex(text: string): string {
  const bytes: Uint8Array = new TextEncoder().encode(text);
  const bitLenHi: number = Math.floor(bytes.length / 0x20000000);
  const bitLenLo: number = (bytes.length % 0x20000000) * 8;
  const paddedLen: number =
    Math.ceil((bytes.length + 9) / 64) * 64;
  const msg = new Uint8Array(paddedLen);
  msg.set(bytes);
  msg[bytes.length] = 0x80;
  const view = new DataView(msg.buffer);
  view.setUint32(paddedLen - 8, bitLenHi);
  view.setUint32(paddedLen - 4, bitLenLo);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let block = 0; block < paddedLen; block += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(block + i * 4);
    }
    for (let i = 16; i < 64; i++) {
      const s0 =
        (rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3)) >>> 0;
      const s1 =
        (rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10)) >>> 0;
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3;
    let e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const sum1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0;
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const temp1 = (h + sum1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const sum0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const temp2 = (sum0 + maj) >>> 0;
      h = g; g = f; f = e;
      e = (d + temp1) >>> 0;
      d = c; c = b; b = a;
      a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((x: number): string => x.toString(16).padStart(8, "0"))
    .join("");
}

/* ------------------------------------------------------------------ */
/* Claim text / URL / address / approval checks (qovenant_guard.py)    */
/* ------------------------------------------------------------------ */

const SHORTENERS: Set<string> = new Set([
  "bit.ly", "t.co", "tinyurl.com", "goo.gl", "rb.gy", "cutt.ly", "s.id",
]);
const SEED_PATTERNS: string[] = [
  "seed phrase", "recovery phrase", "mnemonic", "private key",
  "kata sandi dompet", "frasa pemulihan",
];
const DEPOSIT_PATTERNS: string[] = [
  "deposit (to|first|now)",
  "deposit .* to (claim|unlock|activate|verify|withdraw)",
  "send .* to (claim|unlock|activate|verify)",
  "pay .* (gas|fee) to claim",
  "top ?up to (claim|withdraw)",
];
const URGENCY_PATTERNS: string[] = [
  "within \\d+ minutes", "hurry", "last chance", "expires (soon|today)",
  "only \\d+ (spots|left)", "act now",
];
const REWARD_PATTERNS: string[] = [
  "guaranteed (profit|return|airdrop)", "free \\d+ (eth|btc|sol|usdt)",
  "double your", "100% (safe|guaranteed)",
];
const APPROVAL_PATTERNS: string[] = [
  "unlimited approval", "approve all", "setapprovalforall",
  "approve .* unlimited", "sign .* to verify (your )?wallet",
];

function scan(
  patterns: string[],
  text: string,
  code: string,
  severity: Severity,
  points: number,
  message: string,
  out: Finding[],
): boolean {
  for (const pat of patterns) {
    if (new RegExp(pat, "i").test(text)) {
      out.push({ code, severity, points, message });
      return true;
    }
  }
  return false;
}

function checkText(text: string): Finding[] {
  const f: Finding[] = [];
  scan(SEED_PATTERNS, text, "seed_request", "critical", 60,
    "Asks for a seed phrase / private key. No legitimate claim ever needs it.", f);
  scan(DEPOSIT_PATTERNS, text, "deposit_to_claim", "critical", 50,
    "Demands a deposit/payment to claim or unlock funds — classic drainer shape.", f);
  scan(APPROVAL_PATTERNS, text, "dangerous_approval", "critical", 45,
    "Pushes an unlimited / approve-all wallet approval.", f);
  scan(URGENCY_PATTERNS, text, "false_urgency", "warn", 15,
    "Uses time pressure to stop you checking.", f);
  scan(REWARD_PATTERNS, text, "unrealistic_reward", "warn", 15,
    "Promises guaranteed / unrealistic rewards.", f);
  return f;
}

function checkUrl(url: string): Finding[] {
  const f: Finding[] = [];
  let parsed: URL;
  try {
    parsed = new URL(url.includes("://") ? url : "https://" + url);
  } catch {
    return [{ code: "unparseable_url", severity: "warn", points: 20,
      message: "URL could not be parsed." }];
  }
  const host: string = parsed.hostname.toLowerCase();
  if (!host) {
    return [{ code: "unparseable_url", severity: "warn", points: 20,
      message: "URL could not be parsed." }];
  }
  if (parsed.protocol !== "https:") {
    f.push({ code: "not_https", severity: "warn", points: 15,
      message: "Link is not HTTPS." });
  }
  if (SHORTENERS.has(host)) {
    f.push({ code: "url_shortener", severity: "warn", points: 20,
      message: "Shortened link hides the real destination." });
  }
  if (host.startsWith("xn--") || host.includes(".xn--")) {
    f.push({ code: "punycode_host", severity: "critical", points: 40,
      message: "Punycode host can impersonate a known brand." });
  }
  const labels: string[] = host.split(".");
  if (labels.length >= 4) {
    f.push({ code: "deep_subdomain", severity: "warn", points: 15,
      message: "Deep subdomain chain — brand name may be faked in a subdomain." });
  }
  if (/(claim|airdrop|reward|bonus|free)/.test(host)) {
    f.push({ code: "claim_bait_domain", severity: "warn", points: 15,
      message: "Domain itself is claim/airdrop bait wording." });
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    f.push({ code: "raw_ip_host", severity: "critical", points: 40,
      message: "Raw IP address host — no accountable domain." });
  }
  return f;
}

function addressFindings(recipient: string, known?: string | null): Finding[] {
  const f: Finding[] = [];
  const r: string = recipient.trim().toLowerCase();
  const k: string = (known ?? "").trim().toLowerCase();
  if (
    k && r !== k && r.length === k.length && r.length >= 12 &&
    r.slice(0, 6) === k.slice(0, 6) && r.slice(-4) === k.slice(-4)
  ) {
    f.push({ code: "address_lookalike", severity: "critical", points: 55,
      message: "Recipient only look-alike-matches your known address " +
        "(same start/end, different middle) — address poisoning shape." });
  }
  return f;
}

function approvalFindings(spenderVerified: boolean, unlimited: boolean): Finding[] {
  const f: Finding[] = [];
  if (unlimited && !spenderVerified) {
    f.push({ code: "unlimited_unverified_spender", severity: "critical", points: 60,
      message: "Unlimited approval to an unverified spender can drain the token later." });
  } else if (unlimited) {
    f.push({ code: "unlimited_approval", severity: "warn", points: 20,
      message: "Unlimited approval: prefer an exact-amount approval you can revoke." });
  } else if (!spenderVerified) {
    f.push({ code: "unverified_spender", severity: "warn", points: 15,
      message: "Spender contract is not verified/known." });
  }
  return f;
}

/** Score findings into a verdict. Identical policy to the Python core. */
export function verdict(findings: Finding[]): Verdict {
  let score: number = Math.min(
    100,
    findings.reduce((sum: number, x: Finding): number => sum + x.points, 0),
  );
  const critical: boolean = findings.some(
    (x: Finding): boolean => x.severity === "critical",
  );
  if (critical) {
    score = Math.max(score, 70);
  }
  const level: Level =
    score >= 70 ? "critical"
    : score >= 45 ? "high"
    : score >= 20 ? "medium"
    : "low";
  const policy: Policy = critical ? "BLOCK" : score >= 20 ? "WARN" : "ALLOW_WITH_CAUTION";
  const safeNextStep: string = {
    BLOCK: "Do not sign or send. Verify only through the project's official channel you open yourself.",
    WARN: "Pause. Open the official site/app yourself (not this link) and compare domain, spender, and amount.",
    ALLOW_WITH_CAUTION: "No known scam signal found — that is not a guarantee. Still compare the full address and amount before signing.",
  }[policy];
  return { score, level, policy, findings, safeNextStep };
}

function withNoSignal(findings: Finding[], message: string): Finding[] {
  if (findings.length === 0) {
    findings.push({ code: "no_signal", severity: "info", points: 0, message });
  }
  return findings;
}

/** Inspect claim/announcement text and/or a claim link (shape only, never fetched). */
export function checkClaim(input: { text?: string; url?: string }): Verdict {
  let findings: Finding[] = [];
  if (input.text) {
    findings = findings.concat(checkText(input.text));
  }
  if (input.url) {
    findings = findings.concat(checkUrl(input.url));
  }
  return verdict(withNoSignal(
    findings, "No known scam signal in the checked input."));
}

/**
 * Address-poisoning shape: same prefix+suffix as a known address,
 * different middle. Exact match is fine; unrelated address is info.
 */
export function checkAddress(recipient: string, known?: string | null): Verdict {
  return verdict(withNoSignal(
    addressFindings(recipient, known),
    "No known scam signal in the checked input."));
}

/** Inspect a described token approval before it is signed. */
export function checkApproval(input: {
  spenderVerified: boolean;
  unlimited: boolean;
}): Verdict {
  return verdict(withNoSignal(
    approvalFindings(input.spenderVerified, input.unlimited),
    "No known scam signal in the checked input."));
}

/* ------------------------------------------------------------------ */
/* Calldata decoder + policy (qovenant_agent.py)                       */
/* ------------------------------------------------------------------ */

const SELECTORS: Record<string, { name: string; fields: string[] }> = {
  "095ea7b3": { name: "approve", fields: ["spender", "amount"] },
  "a9059cbb": { name: "transfer", fields: ["recipient", "amount"] },
  "23b872dd": { name: "transferFrom", fields: ["from", "recipient", "amount"] },
  "a22cb465": { name: "setApprovalForAll", fields: ["operator", "approved"] },
  "d505accf": {
    name: "permit",
    fields: ["owner", "spender", "value", "deadline", "v", "r", "s"],
  },
};
const ADDRESS_FIELDS: Set<string> = new Set([
  "spender", "recipient", "from", "operator", "owner",
]);

function malformed(selector: string, detail: string, fn = "malformed"): Decoded {
  return { function: fn, selector, args: {}, malformed: true, detail };
}

/**
 * Decode calldata for the 5 known selectors. Amount-like fields are
 * `bigint`, or the string "unlimited" for MAX_UINT256 (as in Python).
 * Unknown selectors and malformed input fail closed in the policy.
 */
export function decodeCalldata(calldata: string): Decoded {
  let raw: string = calldata.trim().toLowerCase();
  if (raw.startsWith("0x")) {
    raw = raw.slice(2);
  }
  if (!raw || raw.length % 2 !== 0) {
    return malformed("", "empty or odd-length hex");
  }
  if (!/^[0-9a-f]+$/.test(raw)) {
    return malformed("", "not hex");
  }
  if (raw.length < 8) {
    return malformed(raw, "shorter than selector");
  }
  const selector: string = raw.slice(0, 8);
  const spec = SELECTORS[selector];
  if (!spec) {
    return {
      function: "unknown", selector, args: {}, malformed: false,
      detail: "selector not in local allowlist",
    };
  }
  const body: string = raw.slice(8);
  const words: number = Math.floor(body.length / 64);
  if (words < spec.fields.length) {
    return malformed(
      selector,
      `expected ${spec.fields.length} words, got ${words}`,
      spec.name,
    );
  }
  const args: Record<string, DecodedArg> = {};
  for (let i = 0; i < spec.fields.length; i++) {
    const field: string = spec.fields[i];
    const word: string = body.slice(i * 64, (i + 1) * 64);
    if (ADDRESS_FIELDS.has(field)) {
      args[field] = "0x" + word.slice(-40);
    } else if (field === "approved") {
      args[field] = BigInt("0x" + word) !== 0n;
    } else if (field === "r" || field === "s") {
      args[field] = "0x" + word;
    } else {
      const value: bigint = BigInt("0x" + word);
      args[field] = value === MAX_UINT256 ? "unlimited" : value;
    }
  }
  return { function: spec.name, selector, args, malformed: false, detail: "" };
}

function calldataPolicy(decoded: Decoded, opts: AnalyzeOptions): Finding[] {
  const targetVerified: boolean = opts.targetVerified ?? false;
  if (decoded.malformed) {
    return [{ code: "malformed_calldata", severity: "critical", points: 70,
      message: "Calldata is malformed; fail closed and do not sign." }];
  }
  if (decoded.function === "unknown") {
    return [{ code: "unknown_selector", severity: "warn", points: 35,
      message: "Unknown function selector; local agent cannot explain this action." }];
  }
  const f: Finding[] = [];
  const a: Record<string, DecodedArg> = decoded.args;
  if (decoded.function === "approve" || decoded.function === "permit") {
    const unlimited: boolean = a["amount"] === "unlimited" || a["value"] === "unlimited";
    if (unlimited && !targetVerified) {
      f.push({ code: "unlimited_unverified_spender", severity: "critical", points: 60,
        message: "Unlimited approval/permit to an unverified spender." });
    } else if (unlimited) {
      f.push({ code: "unlimited_approval", severity: "warn", points: 20,
        message: "Unlimited approval; prefer exact amount." });
    } else if (!targetVerified) {
      f.push({ code: "unverified_spender", severity: "warn", points: 15,
        message: "Spender is not verified/known." });
    }
  }
  if (decoded.function === "setApprovalForAll" && a["approved"] === true) {
    if (!targetVerified) {
      f.push({ code: "approval_for_all_unverified", severity: "critical", points: 65,
        message: "Approval-for-all to an unverified operator." });
    } else {
      f.push({ code: "approval_for_all", severity: "warn", points: 30,
        message: "Approval-for-all grants broad NFT control." });
    }
  }
  const recipient: DecodedArg | undefined = a["recipient"];
  if (typeof recipient === "string" && recipient) {
    for (const finding of addressFindings(recipient, opts.known)) {
      f.push(finding);
    }
  }
  return withNoSignal(f, "No known policy violation in decoded action.");
}

function explain(
  decision: Policy,
  decoded: Decoded,
  findings: Finding[],
  lang: "en" | "id",
): string {
  const codes: string = findings.map((x: Finding): string => x.code).join(", ");
  if (lang === "id") {
    return `Agent membaca fungsi ${decoded.function} dan policy lokal memberi ` +
      `${decision}. Temuan: ${codes}. Agent tidak menandatangani ` +
      `atau mengirim apa pun; keputusan akhir tetap manusia.`;
  }
  return `Agent decoded ${decoded.function}; local policy returned ` +
    `${decision}. Findings: ${codes}. Agent signs and sends ` +
    `nothing; the human makes the final decision.`;
}

/** Decode calldata and apply the deterministic pre-sign policy. */
export function analyzeCalldata(
  calldata: string,
  opts: AnalyzeOptions = {},
): AgentResult {
  const decoded: Decoded = decodeCalldata(calldata);
  const findings: Finding[] = calldataPolicy(decoded, opts);
  const v: Verdict = verdict(findings);
  return {
    decision: v.policy,
    score: v.score,
    level: v.level,
    decoded,
    findings,
    explanation: explain(v.policy, decoded, findings, opts.lang ?? "en"),
    safeNextStep: v.safeNextStep,
    capabilities: capabilities(),
  };
}

/* ------------------------------------------------------------------ */
/* Frontier slice (qovenant_frontier.py)                               */
/* ------------------------------------------------------------------ */

const PRIVATE_KEY_RE: RegExp = /^0x[0-9a-fA-F]{64}$/;
const WORD_RE: RegExp = /^[a-z]{3,8}$/;
const SECRET_PHRASES: string[] = [
  "seed phrase", "recovery phrase", "mnemonic", "private key", "frasa pemulihan",
];
const HUMAN_DECISIONS: Set<string> = new Set([
  "acknowledged_do_not_sign", "acknowledged_proceed_manually",
]);

/**
 * Return a reason code if the input looks like a secret, else null.
 * The input itself is never returned, logged, or stored by callers.
 */
export function secretTripwire(text: string): string | null {
  const stripped: string = text.trim();
  if (PRIVATE_KEY_RE.test(stripped)) {
    return "secret_input_refused";
  }
  const words: string[] = stripped.toLowerCase().split(/\s+/).filter(Boolean);
  if (
    [12, 15, 18, 21, 24].includes(words.length) &&
    words.every((w: string): boolean => WORD_RE.test(w))
  ) {
    return "secret_input_refused";
  }
  const lowered: string = stripped.toLowerCase();
  if (SECRET_PHRASES.some((phrase: string): boolean => lowered.includes(phrase))) {
    return "secret_input_refused";
  }
  return null;
}

function structured(input: {
  decision: Policy;
  score: number;
  level: Level;
  reasonCodes: string[];
  fn: string;
  selector: string;
  inputHash: string;
  safeNextStep: string;
}): StructuredVerdict {
  const interrupt: boolean = input.decision === "WARN" || input.decision === "BLOCK";
  return {
    schema_version: SCHEMA_VERSION,
    decision: input.decision,
    score: input.score,
    level: input.level,
    reason_codes: [...input.reasonCodes],
    decoded: { function: input.fn, selector: input.selector },
    human_interrupt: interrupt,
    checkpoint: {
      // Idempotent: same input + verdict -> same id, every time.
      id: sha256Hex(`${input.inputHash}:${input.decision}`).slice(0, 16),
      status: interrupt ? "awaiting_human" : "completed",
      human_decision: null,
      executed: false,
    },
    capabilities: capabilities(),
    trace: { input_sha256: input.inputHash, redacted: true },
    safe_next_step: input.safeNextStep,
  };
}

/** Output guardrail: return schema/policy violations (empty = valid). */
export function validateStructured(result: StructuredVerdict): string[] {
  const problems: string[] = [];
  if (result.schema_version !== SCHEMA_VERSION) {
    problems.push("bad_schema_version");
  }
  if (!["ALLOW_WITH_CAUTION", "WARN", "BLOCK"].includes(result.decision)) {
    problems.push("bad_decision");
  }
  if (!Number.isInteger(result.score) || result.score < 0 || result.score > 100) {
    problems.push("bad_score");
  }
  if (!result.reason_codes || result.reason_codes.length === 0) {
    problems.push("missing_reason_codes");
  }
  if (Object.values(result.capabilities ?? {}).some(Boolean)) {
    problems.push("capability_escalation");
  }
  if (result.checkpoint?.executed) {
    problems.push("executed_must_be_false");
  }
  if (
    (result.decision === "WARN" || result.decision === "BLOCK") &&
    !result.human_interrupt
  ) {
    problems.push("missing_human_interrupt");
  }
  if (!result.trace?.redacted) {
    problems.push("trace_not_redacted");
  }
  return problems;
}

/**
 * Guardrailed, structured, checkpointed verdict for one calldata,
 * conforming to verdict.schema.json (qovenant.verdict/1). The trace
 * holds only the input SHA-256: no calldata, addresses, or secrets.
 */
export function analyzeGuarded(
  calldata: string,
  opts: AnalyzeOptions = {},
): StructuredVerdict {
  const inputHash: string = sha256Hex(calldata.trim());
  let result: StructuredVerdict;
  if (secretTripwire(calldata)) {
    result = structured({
      decision: "BLOCK", score: 95, level: "critical",
      reasonCodes: ["secret_input_refused"],
      fn: "refused", selector: "", inputHash,
      safeNextStep: "Do not paste a seed phrase or private key " +
        "anywhere. Qovenant never needs it.",
    });
  } else {
    const core: AgentResult = analyzeCalldata(calldata, opts);
    result = structured({
      decision: core.decision, score: core.score, level: core.level,
      reasonCodes: core.findings.map((x: Finding): string => x.code),
      fn: core.decoded.function,
      selector: core.decoded.selector,
      inputHash, safeNextStep: core.safeNextStep,
    });
  }
  const problems: string[] = validateStructured(result);
  if (problems.length > 0) {
    // Fail closed: never hand out an invalid verdict.
    throw new Error(`structured verdict invalid: ${problems.join(", ")}`);
  }
  return result;
}

/**
 * Record the human's decision on an interrupted checkpoint. This never
 * signs, sends, approves, or calls anything; it only closes the
 * checkpoint with what the human chose to do themselves.
 */
export function resumeCheckpoint(
  result: StructuredVerdict,
  humanDecision: string,
): StructuredVerdict {
  if (!HUMAN_DECISIONS.has(humanDecision)) {
    throw new Error(`unknown human decision: ${humanDecision}`);
  }
  if (result.checkpoint.status !== "awaiting_human") {
    throw new Error("checkpoint is not awaiting a human decision");
  }
  const resumed: StructuredVerdict = JSON.parse(
    JSON.stringify(result),
  ) as StructuredVerdict;
  resumed.checkpoint.status = "closed_by_human";
  resumed.checkpoint.human_decision = humanDecision;
  resumed.checkpoint.executed = false;
  const problems: string[] = validateStructured(resumed);
  if (problems.length > 0) {
    throw new Error(`structured verdict invalid: ${problems.join(", ")}`);
  }
  return resumed;
}
