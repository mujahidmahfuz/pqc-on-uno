// node test_decaps.js  - decapsulation from the 64-byte seed (d, z), in the emulator.
//   keys:        NIST keyGen vectors
//   ciphertexts: made by the encapsulation that passes NIST vectors
//   reject key:  SHAKE256(z || c), computed here by Node (independent)
'use strict';
const fs = require('fs'), path = require('path'), cp = require('child_process'), crypto = require('crypto');
const TOOLS = path.join(__dirname, '..', '..', '..', '..', 'tools', 'mlkem_nist_test');
const run = require(path.join(TOOLS, 'emu.js'));

const BIN = process.env.LOCALAPPDATA + '\\Arduino15\\packages\\arduino\\tools\\avr-gcc\\7.3.0-atmel3.6.1-arduino7\\bin\\';
const SRC = path.join(__dirname, '..', 'ML_KEM_512_Decaps');
const out = path.join(__dirname, 'build', 'decaps');
const hex = s => Buffer.from(s, 'hex');
const sha3 = b => crypto.createHash('sha3-256').update(b).digest();

fs.mkdirSync(path.dirname(out), { recursive: true });
const res = cp.spawnSync(BIN + 'avr-gcc.exe', ['-mmcu=atmega328p', '-Os', '-flto', '-std=gnu11', '-Wall',
  '-ffunction-sections', '-fdata-sections', '-Wl,--gc-sections', '-I', SRC, path.join(__dirname, 'harness_decaps.c'),
  path.join(SRC, 'k512_kem.c'), path.join(SRC, 'fips202.c'), '-o', out + '.elf'], { encoding: 'utf8' });
if (res.status !== 0) { console.log(res.stderr); process.exit(1); }
cp.execFileSync(BIN + 'avr-objcopy.exe', ['-O', 'binary', '-R', '.eeprom', out + '.elf', out + '.bin']);
const sym = {};
for (const l of cp.execFileSync(BIN + 'avr-nm.exe', [out + '.elf'], { encoding: 'utf8' }).split('\n')) {
  const m = l.trim().split(/\s+/);
  if (m.length === 3) sym[m[2].replace(/\.(lto_priv|\d+).*$/, '')] = parseInt(m[0], 16);
}
const image = fs.readFileSync(out + '.bin');

function exec(op, arrays, eeprom = new Uint8Array(1024).fill(255)) {
  const flash = Buffer.from(image);
  for (const [name, data] of Object.entries({ op_pgm: Buffer.from([op]), ...arrays }))
    if (sym[name] !== undefined) data.copy(flash, sym[name]);
  const r = run(flash, { eeprom, put() {}, get: () => 0, rewind() {} });
  const at = n => sym[n] & 0xffff;
  return { ee: Buffer.from(eeprom), k: Buffer.from(r.M.slice(at('g_out'), at('g_out') + 32)),
    ret: r.M[at('g_ret')], cyc: r.cyc, margin: r.minSP + 1 - at('__bss_end') };
}

const kg = require('./keygen_vectors.json').testGroups.find(g => g.parameterSet === 'ML-KEM-512').tests;
let okKg = 0, okK = 0, okRej = 0, margin = 9999, nRej = 0, okTime = 0, okRead = 0;
const cycles = [];

kg.forEach((t, n) => {
  const d = hex(t.d), z = hex(t.z), ek = hex(t.ek);
  const made = exec(1, { d_pgm: d });               // EEPROM now holds ek and H(ek)
  okKg += made.ee.subarray(0, 800).equals(ek) && made.ee.subarray(800, 832).equals(sha3(ek));

  const m = crypto.createHash('sha256').update('msg ' + n).digest();
  const enc = exec(2, { pk_pgm: ek, h_pgm: sha3(ek), m_pgm: m });
  const ct = enc.ee.subarray(0, 768);

  const dec = c => {                                // ciphertext arrives over ek
    const ee = Uint8Array.from(made.ee);
    ee.set(c);
    const r = exec(3, { d_pgm: d, z_pgm: z }, Uint8Array.from(ee));
    okRead += r.ee.equals(Buffer.from(ee));         // decapsulation writes nothing
    margin = Math.min(margin, r.margin);
    return r;
  };
  const good = dec(ct);
  okK += good.ret === 0 && good.k.equals(enc.k);
  cycles.push(good.cyc);

  for (const at of [0, 400, 767]) {                 // first u, second u, last v byte
    const bad = Buffer.from(ct); bad[at] ^= 1 << (n & 7);
    const r = dec(bad);
    const want = crypto.createHash('shake256', { outputLength: 32 }).update(z).update(bad).digest();
    nRej++;
    okRej += r.ret === 1 && r.k.equals(want);
    okTime += r.cyc === good.cyc;                   // same time, accepted or not
  }
});

// one key, many messages: decapsulation time must not depend on the message
const first = kg[0], ek0 = hex(first.ek);
const made0 = exec(1, { d_pgm: hex(first.d) });
const times = new Set();
for (let i = 0; i < 12; i++) {
  const m = crypto.createHash('sha256').update('timing ' + i).digest();
  const ee = Uint8Array.from(made0.ee);
  const enc = exec(2, { pk_pgm: ek0, h_pgm: sha3(ek0), m_pgm: m });
  ee.set(enc.ee.subarray(0, 768));
  const r = exec(3, { d_pgm: hex(first.d), z_pgm: hex(first.z) }, ee);
  if (r.ret !== 0 || !r.k.equals(enc.k)) throw new Error('timing round trip failed');
  times.add(r.cyc);
}

const n = kg.length;
console.log(`12 messages, one key   : ${times.size} distinct cycle count(s)`);
console.log(`KeyGen (after refactor): ${okKg}/${n}`);
console.log(`Decaps, valid ct       : ${okK}/${n}`);
console.log(`Decaps, tampered ct    : ${okRej}/${nRej}`);
console.log(`Same cycles valid/bad  : ${okTime}/${nRej}`);
console.log(`EEPROM left unchanged  : ${okRead}/${n + nRej}`);
console.log(`cycles ${Math.min(...cycles)}..${Math.max(...cycles)}  smallest stack margin ${margin} B (no interrupts)`);
process.exit(okKg === n && okK === n && okRej === nRej && okTime === nRej && okRead === n + nRej && times.size === 1 ? 0 : 1);
