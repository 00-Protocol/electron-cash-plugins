'use strict';
/**
 * 00 Protocol — Stealth Plugin test suite
 * Tests the BIP352 aggregated ECDH implementation end-to-end via the
 * same stdin/stdout bridge that plugin.py uses.
 *
 * Run:  node stealth.test.js
 * Requires: Node.js 14+, no external packages.
 */

const { execFileSync } = require('child_process');
const crypto           = require('crypto');
const path             = require('path');

const STEALTH_JS = path.join(__dirname, 'stealth.js');

/* ── Minimal test runner ──────────────────────────────────────────────────── */
let _passed = 0, _failed = 0;

async function test(name, fn) {
  try {
    await fn();
    console.log(`  ✅  ${name}`);
    _passed++;
  } catch (e) {
    console.error(`  ❌  ${name}`);
    console.error(`       ${e.message}`);
    _failed++;
  }
}

function assert(cond, msg)    { if (!cond) throw new Error(msg || 'assertion failed'); }
function eq(a, b, msg)        { if (a !== b) throw new Error(msg || `\n     got:      ${a}\n     expected: ${b}`); }
function neq(a, b, msg)       { if (a === b) throw new Error(msg || `values should differ but both = ${a}`); }

/* ── Subprocess bridge (same pattern as plugin.py._call_js) ─────────────── */
function callStealth(action, params = {}) {
  const input = JSON.stringify({ action, params });
  let out;
  try {
    out = execFileSync('node', [STEALTH_JS], {
      input,
      encoding: 'utf8',
      timeout: 15_000,
    });
  } catch (e) {
    throw new Error(`process error: ${e.message}`);
  }
  let result;
  try { result = JSON.parse(out); } catch { throw new Error(`invalid JSON: ${out.slice(0, 120)}`); }
  if (result?.error) throw new Error(`stealth.js returned error: ${result.error}`);
  return result;
}

/* ── Crypto helpers (no external deps) ───────────────────────────────────── */
function sha256(buf)    { return crypto.createHash('sha256').update(buf).digest(); }
function ripemd160(buf) { return crypto.createHash('ripemd160').update(buf).digest(); }
function hash160hex(pubHex) {
  return ripemd160(sha256(Buffer.from(pubHex, 'hex'))).toString('hex');
}

/* ── Build a minimal P2PKH raw TX for testing ────────────────────────────── */
/**
 * Constructs a minimal valid raw TX hex with:
 *   - 1 P2PKH input carrying `senderPubHex` in scriptSig
 *   - 1 P2PKH output paying to `outputHash160Hex`
 *
 * The fake DER signature is all 0x30 bytes — we never verify sigs.
 * prevTxidLE must be non-zero (otherwise treated as coinbase).
 */
function buildMockTx(prevTxidLE, senderPubHex, outputHash160Hex, valueSats = 100_000) {
  // Input scriptSig: <0x47 push><71 fake sig bytes><0x21 push><33 pubkey bytes>
  const fakeSig   = Buffer.alloc(71, 0x30);
  const pubBuf    = Buffer.from(senderPubHex, 'hex');
  const scriptSig = Buffer.concat([Buffer.from([0x47]), fakeSig, Buffer.from([0x21]), pubBuf]);

  const vout  = Buffer.alloc(4);              vout.writeUInt32LE(0);
  const seq   = Buffer.alloc(4, 0xff);

  // Output: P2PKH script = OP_DUP OP_HASH160 <hash160> OP_EQUALVERIFY OP_CHECKSIG
  const valueBuf = Buffer.allocUnsafe(8);     valueBuf.writeBigUInt64LE(BigInt(valueSats));
  const h160     = Buffer.from(outputHash160Hex, 'hex');
  const outScript = Buffer.concat([Buffer.from([0x76, 0xa9, 0x14]), h160, Buffer.from([0x88, 0xac])]);

  return Buffer.concat([
    Buffer.from([0x02, 0x00, 0x00, 0x00]),    // version 2
    Buffer.from([0x01]),                        // 1 input
    prevTxidLE,
    vout,
    Buffer.from([scriptSig.length]),            // scriptLen varint (< 0xfd)
    scriptSig,
    seq,
    Buffer.from([0x01]),                        // 1 output
    valueBuf,
    Buffer.from([outScript.length]),            // 0x19 = 25
    outScript,
    Buffer.alloc(4),                            // locktime
  ]).toString('hex');
}

/* ── Known test vectors ───────────────────────────────────────────────────── */

// Sender privkey = 1 → pubkey = G (secp256k1 generator point)
const SENDER_PRIV_1 = '0'.repeat(63) + '1';
const SENDER_PUB_G  = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';

// Sender privkey = 2 → pubkey = 2*G
const SENDER_PRIV_2 = '0'.repeat(63) + '2';

// prevTxid: all 0xab bytes → LE == BE (easy to reason about)
const PREV_TXID_LE    = Buffer.alloc(32, 0xab);
const PREV_TXID_BE_HEX = PREV_TXID_LE.toString('hex'); // 'abab…ab'

// Recipient derived from a known raw private key
const RECIP_RAW_PRIV = '0'.repeat(63) + '3';

/* ═══════════════════════════════════════════════════════════════════════════
   TEST SUITE
   ═══════════════════════════════════════════════════════════════════════════ */
(async () => {
  console.log('\n' + '═'.repeat(55));
  console.log(' 00 Protocol — stealth.js BIP352 test suite');
  console.log('═'.repeat(55) + '\n');

  /* ── 1. Self-test ─────────────────────────────────────────────────────── */
  console.log('── Basics ───────────────────────────────────────────────');

  await test('self-test action', () => {
    const r = callStealth('test');
    assert(r.ok === true, 'ok flag missing');
    // privToPub result must be a valid compressed pubkey (02/03 + 32 bytes = 66 hex chars)
    assert(r.privToPub?.length === 66, `privToPub must be 66 hex chars, got: ${r.privToPub}`);
    assert(r.privToPub.startsWith('02') || r.privToPub.startsWith('03'),
      `privToPub must start with 02 or 03, got: ${r.privToPub.slice(0, 2)}`);
    assert(r.paycode?.startsWith('stealth:'), 'paycode prefix');
  });

  /* ── 2. Key derivation ───────────────────────────────────────────────── */
  console.log('── Key derivation ───────────────────────────────────────');

  let scanPriv, scanPub, spendPriv, spendPub, paycode;

  await test('derive_keys_raw — deterministic output', () => {
    const r1 = callStealth('derive_keys_raw', { rawPrivKey: RECIP_RAW_PRIV });
    const r2 = callStealth('derive_keys_raw', { rawPrivKey: RECIP_RAW_PRIV });
    eq(r1.scanPriv,  r2.scanPriv,  'scanPriv not deterministic');
    eq(r1.spendPriv, r2.spendPriv, 'spendPriv not deterministic');
    eq(r1.paycode,   r2.paycode,   'paycode not deterministic');
    assert(r1.paycode.startsWith('stealth:'), 'paycode must start with stealth:');
    assert(r1.scanPub.length === 66,  'scanPub must be 33-byte hex');
    assert(r1.spendPub.length === 66, 'spendPub must be 33-byte hex');
    ({ scanPriv, scanPub, spendPriv, spendPub, paycode } = r1);
  });

  await test('derive_keys_from_seed — deterministic from BIP39 mnemonic', () => {
    const MNEMONIC = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
    const r1 = callStealth('derive_keys_from_seed', { seed: MNEMONIC });
    const r2 = callStealth('derive_keys_from_seed', { seed: MNEMONIC });
    eq(r1.paycode, r2.paycode, 'paycode not deterministic from seed');
    assert(r1.paycode.startsWith('stealth:'), 'paycode prefix');
    // Different seed → different paycode
    const r3 = callStealth('derive_keys_from_seed', { seed: MNEMONIC.replace('about', 'above') });
    neq(r1.paycode, r3.paycode, 'different seed must give different paycode');
  });

  await test('make_paycode / parse_paycode round-trip', () => {
    const mk = callStealth('make_paycode', { scanPub, spendPub });
    assert(mk.paycode.startsWith('stealth:'), 'paycode prefix');
    const parsed = callStealth('parse_paycode', { paycode: mk.paycode });
    eq(parsed.scanPub,  scanPub,  'scanPub round-trip');
    eq(parsed.spendPub, spendPub, 'spendPub round-trip');
  });

  /* ── 3. TX parsing ───────────────────────────────────────────────────── */
  console.log('── TX parsing ───────────────────────────────────────────');

  await test('parse_tx — extracts pubkey + outpointTxidBE + outpointVout', () => {
    const rawTxHex = buildMockTx(PREV_TXID_LE, SENDER_PUB_G, hash160hex(SENDER_PUB_G));
    const inputs = callStealth('parse_tx', { rawTxHex });
    assert(Array.isArray(inputs) && inputs.length === 1, `expected 1 input, got ${inputs.length}`);
    eq(inputs[0].pubkey, SENDER_PUB_G, 'pubkey');
    eq(inputs[0].outpointTxidBE, PREV_TXID_BE_HEX, 'outpointTxidBE');
    eq(inputs[0].outpointVout,   0,                 'outpointVout');
    assert(inputs[0].outpoint.length === 72, 'legacy outpoint field (36-byte hex)');
  });

  await test('parse_tx — coinbase input is skipped', () => {
    const coinbaseTxid = Buffer.alloc(32, 0); // all zeros = coinbase
    const rawTxHex = buildMockTx(coinbaseTxid, SENDER_PUB_G, hash160hex(SENDER_PUB_G));
    const inputs = callStealth('parse_tx', { rawTxHex });
    eq(inputs.length, 0, 'coinbase input must be skipped');
  });

  /* ── 4. BIP352 sender derive_address ─────────────────────────────────── */
  console.log('── BIP352 sender: derive_address ────────────────────────');

  let derivedAddr1, derivedPub1, derivedC1;

  await test('BIP352 derive_address — single input returns CashAddr', () => {
    const r = callStealth('derive_address', {
      senderPrivs: [SENDER_PRIV_1],
      outpoints:   [{ txidBE: PREV_TXID_BE_HEX, vout: 0 }],
      recipScanPub:  scanPub,
      recipSpendPub: spendPub,
    });
    assert(r.addr.startsWith('bitcoincash:'), `expected CashAddr, got: ${r.addr}`);
    assert(r.pub.length === 66,  'pub must be 33-byte hex');
    assert(r.c.length   === 64,  'c must be 32-byte hex');
    derivedAddr1 = r.addr;
    derivedPub1  = r.pub;
    derivedC1    = r.c;
  });

  await test('BIP352 derive_address — deterministic (same inputs → same addr)', () => {
    const r = callStealth('derive_address', {
      senderPrivs: [SENDER_PRIV_1],
      outpoints:   [{ txidBE: PREV_TXID_BE_HEX, vout: 0 }],
      recipScanPub:  scanPub,
      recipSpendPub: spendPub,
    });
    eq(r.addr, derivedAddr1, 'addr not deterministic');
    eq(r.pub,  derivedPub1,  'pub not deterministic');
  });

  await test('BIP352 derive_address — different outpoint → different addr', () => {
    const r = callStealth('derive_address', {
      senderPrivs: [SENDER_PRIV_1],
      outpoints:   [{ txidBE: 'cc'.repeat(32), vout: 0 }],
      recipScanPub:  scanPub,
      recipSpendPub: spendPub,
    });
    neq(r.addr, derivedAddr1, 'different outpoint must give different addr');
  });

  await test('BIP352 derive_address — 2-input aggregation ≠ single-input', () => {
    const r = callStealth('derive_address', {
      senderPrivs: [SENDER_PRIV_1, SENDER_PRIV_2],
      outpoints:   [
        { txidBE: PREV_TXID_BE_HEX, vout: 0 },
        { txidBE: '02'.repeat(32),  vout: 1 },
      ],
      recipScanPub:  scanPub,
      recipSpendPub: spendPub,
    });
    neq(r.addr, derivedAddr1, '2-input should differ from 1-input (different a_sum + outpoints)');
  });

  /* ── 5. BIP352 receiver: detect_payment ──────────────────────────────── */
  console.log('── BIP352 receiver: detect_payment ──────────────────────');

  await test('detect_payment — finds BIP352 stealth output', () => {
    assert(derivedPub1, 'derivedPub1 must be set');
    const h160 = hash160hex(derivedPub1);
    const rawTxHex = buildMockTx(PREV_TXID_LE, SENDER_PUB_G, h160, 100_000);

    const detected = callStealth('detect_payment', { rawTxHex, scanPriv, spendPub });
    assert(Array.isArray(detected) && detected.length > 0,
      'detect_payment found nothing — BIP352 round-trip broken');
    eq(detected[0].vout,  0,       'vout');
    eq(detected[0].value, 100_000, 'value');
    eq(detected[0].pub,  derivedPub1, 'pub must match sender-derived pub');
    eq(detected[0].addr, derivedAddr1, 'addr must match sender-derived addr');
  });

  await test('detect_payment — does NOT find payment to wrong recipient', () => {
    // Use wrong spend pubkey (G instead of real spendPub)
    const WRONG_SPEND_PUB = SENDER_PUB_G;
    const rWrong = callStealth('derive_address', {
      senderPrivs: [SENDER_PRIV_1],
      outpoints:   [{ txidBE: PREV_TXID_BE_HEX, vout: 0 }],
      recipScanPub:  scanPub,
      recipSpendPub: WRONG_SPEND_PUB, // wrong recipient
    });
    const h160Wrong = hash160hex(rWrong.pub);
    const rawTxHex  = buildMockTx(PREV_TXID_LE, SENDER_PUB_G, h160Wrong, 100_000);

    // Scan with correct keys — should NOT detect (wrong recipient)
    const detected = callStealth('detect_payment', { rawTxHex, scanPriv, spendPub });
    eq(detected.length, 0, 'should not detect payment meant for wrong recipient');
  });

  await test('detect_payment — no false positive on random P2PKH output', () => {
    const randomH160 = crypto.randomBytes(20).toString('hex');
    const rawTxHex   = buildMockTx(PREV_TXID_LE, SENDER_PUB_G, randomH160, 100_000);
    const detected   = callStealth('detect_payment', { rawTxHex, scanPriv, spendPub });
    eq(detected.length, 0, 'false positive on random output');
  });

  /* ── 6. Legacy backward compat ───────────────────────────────────────── */
  console.log('── Legacy backward compat ───────────────────────────────');

  await test('legacy derive_address (single senderPriv + outpoint hex)', () => {
    const outpointHex = PREV_TXID_LE.toString('hex') + '00000000';
    const r = callStealth('derive_address', {
      senderPriv:    SENDER_PRIV_1,
      recipScanPub:  scanPub,
      recipSpendPub: spendPub,
      outpoint:      outpointHex,
    });
    assert(r.addr.startsWith('bitcoincash:'), 'legacy addr must be CashAddr');
    assert(r.pub.length === 66, 'legacy pub must be 33-byte hex');
    // Legacy uses senderPub as tweak, BIP352 uses input_hash — so results MUST differ
    neq(r.addr, derivedAddr1, 'legacy and BIP352 must give different addresses (incompatible protocols)');
  });

  /* ── 7. Spending key ─────────────────────────────────────────────────── */
  await test('spending_key — spendPriv + c mod N (non-zero result)', () => {
    const r = callStealth('spending_key', { spendPriv, c: derivedC1 });
    assert(r.key && r.key.length === 64, 'spending key must be 32-byte hex');
    neq(r.key, spendPriv, 'spending key must differ from spendPriv when c ≠ 0');
  });

  /* ── Summary ─────────────────────────────────────────────────────────── */
  console.log('\n' + '─'.repeat(55));
  const total = _passed + _failed;
  const icon  = _failed === 0 ? '🎉' : '⚠️ ';
  console.log(`  ${icon}  ${_passed}/${total} passed  |  ${_failed} failed\n`);
  if (_failed > 0) process.exit(1);
})();
