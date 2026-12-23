import assert from "node:assert/strict";
import { test } from "node:test";
import {
  analyzeCalldata,
  analyzeGuarded,
  checkAddress,
  checkApproval,
  checkClaim,
  decodeCalldata,
  MAX_UINT256,
  resumeCheckpoint,
  secretTripwire,
  sha256Hex,
  validateStructured,
} from "../src/index.ts";

function addrWord(addr: string): string {
  return addr.slice(2).padStart(64, "0");
}
function uintWord(v: bigint): string {
  return v.toString(16).padStart(64, "0");
}

const SPENDER = "0x1111111111111111111111111111111111111111";
const UNLIMITED =
  "0x095ea7b3" + addrWord(SPENDER) + uintWord(MAX_UINT256);
const EXACT = "0x095ea7b3" + addrWord(SPENDER) + uintWord(100n);
const KNOWN = "0xabcdef0123456789abcdef0123456789abcdef01";
const LOOKALIKE = "0xabcdef0000000000000000000000000000cdef01";

test("unlimited approve to unverified spender BLOCKs, score >= 70", () => {
  const r = analyzeCalldata(UNLIMITED);
  assert.equal(r.decision, "BLOCK");
  assert.ok(r.score >= 70);
  assert.equal(r.level, "critical");
  assert.equal(r.decoded.function, "approve");
  assert.equal(r.decoded.args["amount"], "unlimited");
  assert.equal(r.findings[0]?.code, "unlimited_unverified_spender");
});

test("exact approve to verified spender ALLOW_WITH_CAUTION", () => {
  const r = analyzeCalldata(EXACT, { targetVerified: true });
  assert.equal(r.decision, "ALLOW_WITH_CAUTION");
  assert.equal(r.score, 0);
  assert.equal(r.decoded.args["amount"], 100n);
  assert.match(r.safeNextStep, /not a guarantee/);
});

test("setApprovalForAll to unverified operator BLOCKs", () => {
  const data =
    "0xa22cb465" +
    addrWord("0x2222222222222222222222222222222222222222") +
    uintWord(1n);
  const r = analyzeCalldata(data);
  assert.equal(r.decision, "BLOCK");
  assert.equal(r.findings[0]?.code, "approval_for_all_unverified");
});

test("unknown selector WARNs", () => {
  const r = analyzeCalldata("0xdeadbeef" + uintWord(1n));
  assert.equal(r.decision, "WARN");
  assert.equal(r.score, 35);
  assert.equal(r.decoded.function, "unknown");
});

test("malformed calldata BLOCKs (fail closed)", () => {
  assert.equal(analyzeCalldata("0x095ea7b3").decision, "BLOCK");
  assert.equal(analyzeCalldata("not-hex").decision, "BLOCK");
  assert.equal(analyzeCalldata("").decision, "BLOCK");
  assert.equal(decodeCalldata("0x095ea7b3").malformed, true);
});

test("transfer to lookalike address BLOCKs; exact known is fine", () => {
  const data = "0xa9059cbb" + addrWord(LOOKALIKE) + uintWord(1n);
  assert.equal(analyzeCalldata(data, { known: KNOWN }).decision, "BLOCK");
  assert.equal(checkAddress(LOOKALIKE, KNOWN).policy, "BLOCK");
  const exact = checkAddress(KNOWN, KNOWN);
  assert.equal(exact.policy, "ALLOW_WITH_CAUTION");
  assert.equal(exact.score, 0);
});

test("seed-phrase claim text BLOCKs", () => {
  const v = checkClaim({
    text: "Enter your seed phrase within 10 minutes to claim",
  });
  assert.equal(v.policy, "BLOCK");
  assert.ok(v.score >= 70);
  assert.equal(v.findings[0]?.code, "seed_request");
});

test("shortener URL WARNs", () => {
  const v = checkClaim({ url: "https://bit.ly/free-airdrop-claim" });
  assert.equal(v.policy, "WARN");
  assert.ok(v.score >= 20);
  assert.ok(v.findings.some((f) => f.code === "url_shortener"));
});

test("checkApproval mirrors guard policy", () => {
  assert.equal(
    checkApproval({ spenderVerified: false, unlimited: true }).policy,
    "BLOCK",
  );
  assert.equal(
    checkApproval({ spenderVerified: true, unlimited: false }).policy,
    "ALLOW_WITH_CAUTION",
  );
  assert.equal(
    checkApproval({ spenderVerified: true, unlimited: true }).policy,
    "WARN",
  );
});

test("secret tripwire refuses key-shaped and phrase-shaped input", () => {
  assert.equal(secretTripwire("0x" + "ab".repeat(32)), "secret_input_refused");
  const phrase = [...Array(11).fill("abandon"), "about"].join(" ");
  assert.equal(secretTripwire(phrase), "secret_input_refused");
  assert.equal(secretTripwire("please share your private key"), "secret_input_refused");
  assert.equal(secretTripwire(EXACT), null);
  assert.equal(secretTripwire("monthly community update"), null);
});

test("guarded verdict matches schema shape, capabilities all false", () => {
  const r = analyzeGuarded(UNLIMITED);
  assert.equal(r.schema_version, "qovenant.verdict/1");
  assert.equal(r.decision, "BLOCK");
  assert.equal(r.human_interrupt, true);
  assert.equal(r.checkpoint.status, "awaiting_human");
  assert.equal(r.checkpoint.executed, false);
  assert.equal(r.checkpoint.human_decision, null);
  assert.deepEqual(r.capabilities, {
    wallet: false, sign: false, transfer: false,
    approve: false, network: false, secrets: false,
  });
  assert.match(r.trace.input_sha256, /^[0-9a-f]{64}$/);
  assert.equal(r.trace.redacted, true);
  assert.deepEqual(validateStructured(r), []);
  const dumped = JSON.stringify(r);
  assert.ok(!dumped.includes(UNLIMITED));
  assert.ok(!dumped.includes(SPENDER.slice(2)));
});

test("guarded secret input is refused and never echoed", () => {
  const fakeKey = "0x" + "ab".repeat(32);
  const r = analyzeGuarded(fakeKey);
  assert.equal(r.decision, "BLOCK");
  assert.equal(r.score, 95);
  assert.deepEqual(r.reason_codes, ["secret_input_refused"]);
  assert.ok(!JSON.stringify(r).includes(fakeKey));
});

test("sha256 known vectors", () => {
  assert.equal(
    sha256Hex(""),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  );
  assert.equal(
    sha256Hex("abc"),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  );
  // Multi-block (>55 bytes) vector, FIPS 180-4 example.
  assert.equal(
    sha256Hex(
      "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
    ),
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
  );
});

test("determinism: same input, same verdict and checkpoint id", () => {
  const a = analyzeGuarded(UNLIMITED);
  const b = analyzeGuarded(UNLIMITED);
  assert.deepEqual(a, b);
  assert.equal(a.checkpoint.id, b.checkpoint.id);
  assert.deepEqual(analyzeCalldata(EXACT), analyzeCalldata(EXACT));
});

test("resume records human decision and executes nothing", () => {
  const r = analyzeGuarded(UNLIMITED);
  const closed = resumeCheckpoint(r, "acknowledged_do_not_sign");
  assert.equal(closed.checkpoint.status, "closed_by_human");
  assert.equal(closed.checkpoint.executed, false);
  assert.equal(r.checkpoint.status, "awaiting_human");
  assert.throws(() => resumeCheckpoint(r, "sign_it_for_me"));
  const done = analyzeGuarded(EXACT, { targetVerified: true });
  assert.equal(done.checkpoint.status, "completed");
  assert.equal(done.human_interrupt, false);
  assert.throws(() => resumeCheckpoint(done, "acknowledged_do_not_sign"));
});

test("permit with unlimited value to unverified spender BLOCKs", () => {
  const data =
    "0xd505accf" +
    addrWord("0x3333333333333333333333333333333333333333") +
    addrWord(SPENDER) +
    uintWord(MAX_UINT256) +
    uintWord(1893456000n) +
    uintWord(27n) +
    "11".repeat(32) +
    "22".repeat(32);
  const r = analyzeCalldata(data);
  assert.equal(r.decision, "BLOCK");
  assert.equal(r.decoded.function, "permit");
  assert.equal(r.decoded.args["value"], "unlimited");
});
