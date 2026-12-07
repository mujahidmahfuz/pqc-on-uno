// Tests k512_fips203_body.h in the ATmega328P emulator.
//   node test_fips203.js
// 1) NIST ACVP key-check vectors  2) no secrets left in RAM after k512_wipe()
'use strict';
const fs = require('fs'), path = require('path'), cp = require('child_process'), crypto = require('crypto'), os = require('os');
const tools = path.join(__dirname, '..', '..', 'tools', 'mlkem_nist_test');
const run = require(path.join(tools, 'emu.js'));
const BIN = process.env.LOCALAPPDATA + '\\Arduino15\\packages\\arduino\\tools\\avr-gcc\\7.3.0-atmel3.6.1-arduino7\\bin\\';
const core = path.join(__dirname, '..', '02-PQC-Restore', 'WP0-baseline');
const groups = JSON.parse(fs.readFileSync(path.join(tools, 'dl', 'acvp.json'))).testGroups;
const group = fn => groups.find(g => g.parameterSet === 'ML-KEM-512' && g.function === fn).tests;

const MAIN = `
#include <avr/io.h>
#include <avr/pgmspace.h>
#include <avr/eeprom.h>
#include <string.h>
#include "k512_kem.c"
#include "k512_fips203_body.h"
const uint8_t op_pgm[1] PROGMEM = {1};
const uint8_t pk_pgm[800] PROGMEM = {1}, sk_pgm[768] PROGMEM = {1};
const uint8_t h_pgm[32] PROGMEM = {1}, z_pgm[32] PROGMEM = {1}, m_pgm[32] PROGMEM = {1};
volatile uint8_t g_ret;
uint8_t g_msg[32], g_out[32];
int main(void) {
    uint8_t op = pgm_read_byte(op_pgm);
    if (op == 1) g_ret = k512_ek_ok(pk_pgm);
    if (op == 2) g_ret = k512_dk_ok(pk_pgm, h_pgm);
    if (op >= 3) {                       /* 3 = enc then dec, 4 = same + wipe */
        memcpy_P(g_msg, m_pgm, 32);
        k512_kem_enc(pk_pgm, h_pgm, g_msg, g_out);
        g_ret = k512_kem_dec(sk_pgm, pk_pgm, h_pgm, z_pgm, g_out);
        memset(g_msg, 0, 32);            /* the caller wipes its own message */
        if (op == 4) k512_wipe();
    }
    DDRB = 0; asm volatile("cli\\n break");
    for (;;) {}
}`;

const out = fs.mkdtempSync(path.join(os.tmpdir(), 'fips203-'));
fs.writeFileSync(path.join(out, 'main.c'), MAIN);
const elf = path.join(out, 't.elf');
cp.execFileSync(BIN + 'avr-gcc.exe', ['-mmcu=atmega328p', '-Os', '-std=gnu11', '-ffunction-sections', '-fdata-sections',
  '-Wl,--gc-sections', '-I', core, '-I', __dirname, path.join(out, 'main.c'), path.join(core, 'fips202.c'), '-o', elf]);
cp.execFileSync(BIN + 'avr-objcopy.exe', ['-O', 'binary', '-R', '.eeprom', elf, elf + '.bin']);
const sym = {};
for (const l of cp.execFileSync(BIN + 'avr-nm.exe', [elf], { encoding: 'utf8' }).split('\n')) {
  const m = l.trim().split(/\s+/);
  if (m.length === 3) sym[m[2]] = parseInt(m[0], 16);
}

function exec(op, data) {
  const flash = Buffer.from(fs.readFileSync(elf + '.bin'));
  flash[sym.op_pgm] = op;
  for (const [name, buf] of Object.entries(data)) buf.copy(flash, sym[name]);
  const r = run(flash, { eeprom: new Uint8Array(1024).fill(255), put() {} });
  return { M: Buffer.from(r.M), ret: r.M[sym.g_ret & 0xffff] };
}

const hex = s => Buffer.from(s, 'hex');
let failed = 0;
const report = (name, ok, extra = '') => { if (!ok) failed++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${name} ${extra}`); };

for (const [fn, op] of [['encapsulationKeyCheck', 1], ['decapsulationKeyCheck', 2]]) {
  const tests = group(fn);
  let good = 0, rejected = 0;
  for (const t of tests) {
    const dk = t.dk && hex(t.dk);
    const data = op === 1 ? { pk_pgm: hex(t.ek) } : { pk_pgm: dk.subarray(768, 1568), h_pgm: dk.subarray(1568, 1600) };
    const got = exec(op, data).ret === 1;
    good += got === t.testPassed;
    rejected += !got;
  }
  report(`NIST ${fn}`, good === tests.length, `${good}/${tests.length} (${rejected} keys rejected)`);
}

// Secrets left behind? Run enc+dec on a valid key, then search all of RAM.
const t = group('decapsulation')[0], dk = hex(t.dk);
const m = crypto.createHash('sha256').update('wipe test').digest();
const data = { sk_pgm: dk.subarray(0, 768), pk_pgm: dk.subarray(768, 1568), h_pgm: dk.subarray(1568, 1600), z_pgm: dk.subarray(1600), m_pgm: m };
const gh = crypto.createHash('sha3-512').update(Buffer.concat([m, data.h_pgm])).digest();
const secrets = { message: m, coins: gh.subarray(32), 'shared key': gh.subarray(0, 32) };
for (const op of [3, 4]) {
  const r = exec(op, data);
  const keyAt = sym.g_out & 0xffff;                // the caller's output buffer is allowed
  const ram = Buffer.from(r.M.subarray(0x100, 0x900));
  ram.fill(0, keyAt - 0x100, keyAt - 0x100 + 32);
  const found = Object.entries(secrets).filter(([, v]) => {
    for (let i = 0; i + 8 <= v.length; i++) if (ram.includes(v.subarray(i, i + 8))) return true;
    return false;
  }).map(([n]) => n);
  const nonzero = ram.filter(b => b !== 0).length;
  if (op === 3) console.log(`      without wipe: ${found.join(', ') || 'nothing'} found, ${nonzero} non-zero bytes`);
  else report('no message / coins / key left after k512_wipe', found.length === 0 && r.ret === 0, `(${nonzero} non-zero bytes)`);
}
fs.rmSync(out, { recursive: true, force: true });
process.exit(failed ? 1 : 0);
