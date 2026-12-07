// node test_keygen.js  - compile with Arduino's avr-gcc, run in the emulator,
// compare with NIST ACVP vectors.
'use strict';
const fs = require('fs'), path = require('path'), cp = require('child_process'), crypto = require('crypto');
const TOOLS = path.join(__dirname, '..', '..', '..', '..', 'tools', 'mlkem_nist_test');
const run = require(path.join(TOOLS, 'emu.js'));

const BIN = process.env.LOCALAPPDATA + '\\Arduino15\\packages\\arduino\\tools\\avr-gcc\\7.3.0-atmel3.6.1-arduino7\\bin\\';
const SRC = path.join(__dirname, '..', 'ML_KEM_512_KeyGen');
const out = path.join(__dirname, 'build', 'keygen');
const hex = s => Buffer.from(s, 'hex');

fs.mkdirSync(path.dirname(out), { recursive: true });
const res = cp.spawnSync(BIN + 'avr-gcc.exe', ['-mmcu=atmega328p', '-Os', '-flto', '-std=gnu11', '-Wall',
  '-ffunction-sections', '-fdata-sections', '-Wl,--gc-sections', '-I', SRC, path.join(__dirname, 'harness_keygen.c'),
  path.join(SRC, 'k512_kem.c'), path.join(SRC, 'fips202.c'), '-o', out + '.elf'], { encoding: 'utf8' });
if (res.status !== 0) { console.log(res.stderr); process.exit(1); }
cp.execFileSync(BIN + 'avr-objcopy.exe', ['-O', 'binary', '-R', '.eeprom', out + '.elf', out + '.bin']);
const sym = {};
for (const l of cp.execFileSync(BIN + 'avr-nm.exe', [out + '.elf'], { encoding: 'utf8' }).split('\n')) {
  const m = l.trim().split(/\s+/);
  if (m.length === 3) sym[m[2].replace(/\.(lto_priv|\d+).*$/, '')] = parseInt(m[0], 16);
}
const image = fs.readFileSync(out + '.bin');

function exec(op, arrays) {
  const flash = Buffer.from(image);
  for (const [name, data] of Object.entries({ op_pgm: Buffer.from([op]), ...arrays }))
    if (sym[name] !== undefined) data.copy(flash, sym[name]);
  const eeprom = new Uint8Array(1024).fill(255);
  const r = run(flash, { eeprom, put() {}, get: () => 0, rewind() {} });
  const at = sym.g_out & 0xffff;
  return { ee: Buffer.from(eeprom), k: Buffer.from(r.M.slice(at, at + 32)), cyc: r.cyc,
    margin: r.minSP + 1 - (sym.__bss_end & 0xffff) };
}

// 1) key generation: EEPROM must hold ek (800 B) then SHA3-256(ek)
const kg = require('./keygen_vectors.json').testGroups.find(g => g.parameterSet === 'ML-KEM-512').tests;
let okEk = 0, okH = 0, margin = 9999;
const cycles = [];
for (const t of kg) {
  const r = exec(1, { d_pgm: hex(t.d) });
  okEk += r.ee.subarray(0, 800).equals(hex(t.ek));
  okH += r.ee.subarray(800, 832).equals(crypto.createHash('sha3-256').update(hex(t.ek)).digest());
  margin = Math.min(margin, r.margin); cycles.push(r.cyc);
}
console.log(`KeyGen : ek ${okEk}/${kg.length}   H(ek) ${okH}/${kg.length}`);
console.log(`         cycles ${Math.min(...cycles)}..${Math.max(...cycles)}  smallest stack margin ${margin} B (no interrupts)`);

// 2) encapsulation still passes after the small refactor of the copied core
const enc = require(path.join(TOOLS, 'dl', 'acvp.json')).testGroups
  .find(g => g.parameterSet === 'ML-KEM-512' && g.function === 'encapsulation').tests;
let okEnc = 0;
for (const t of enc) {
  const ek = hex(t.ek);
  const r = exec(2, { pk_pgm: ek, h_pgm: crypto.createHash('sha3-256').update(ek).digest(), m_pgm: hex(t.m) });
  okEnc += r.ee.subarray(0, 768).equals(hex(t.c)) && r.k.equals(hex(t.k));
}
console.log(`Encaps : ${okEnc}/${enc.length}`);
process.exit(okEk === kg.length && okH === kg.length && okEnc === enc.length ? 0 : 1);
