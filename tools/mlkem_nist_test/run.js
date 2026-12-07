// Build each KEM (before and after the fixes) with avr-gcc, run NIST vectors.
'use strict';
const fs = require('fs'), path = require('path'), cp = require('child_process'), crypto = require('crypto');
const run = require('./emu.js');

const S = __dirname;
const BIN = process.env.LOCALAPPDATA + '\\Arduino15\\packages\\arduino\\tools\\avr-gcc\\7.3.0-atmel3.6.1-arduino7\\bin\\';
const NEW = process.env.KEM_ROOT || path.resolve(__dirname, '..', '..');
const DIRS = { 512: 'ml-kem\\ml-kem-512\\phase1\\method5_kyber512_kem', 768: 'ml-kem\\ml-kem-768\\ML_KEM_768', 1024: 'ml-kem\\ml-kem-1024\\ML_KEM_1024' };
const DIRS_OLD = { 512: 'method5_kyber512_kem', 768: 'ML-KEM-768\\ML_KEM_768', 1024: 'ML-KEM-1024\\ML_KEM_1024' };   // layout of the unfixed copies in ./orig
if (process.env.DIR512) DIRS[512] = process.env.DIR512;
const N = Number(process.argv[2] || 5);
const vec = JSON.parse(fs.readFileSync(path.join(S, 'dl', 'acvp.json'))).testGroups;

function build(set, root, tag) {
  const dir = path.join(root, (root === path.join(S, 'orig') ? DIRS_OLD : DIRS)[set]);
  const out = path.join(S, 'build', `${tag}_${set}`);
  fs.mkdirSync(path.dirname(out), { recursive: true });
  const res = cp.spawnSync(BIN + 'avr-gcc.exe', ['-mmcu=atmega328p', '-g', '-Os', '-flto', '-std=gnu11', '-Wall',
    '-ffunction-sections', '-fdata-sections', '-Wl,--gc-sections', `-DSET=${set}`, '-I', dir,
    path.join(S, 'harness.c'), path.join(dir, `k${set}_kem.c`), path.join(dir, 'fips202.c'), '-o', out + '.elf'],
    { encoding: 'utf8' });
  if (res.status !== 0) throw new Error(res.stderr);
  const warn = res.stderr.split('\n').filter(l => /warning:.*(shift|overflow)/.test(l)).length;
  cp.execFileSync(BIN + 'avr-objcopy.exe', ['-O', 'binary', '-R', '.eeprom', out + '.elf', out + '.bin']);
  const sym = {};
  for (const l of cp.execFileSync(BIN + 'avr-nm.exe', [out + '.elf'], { encoding: 'utf8' }).split('\n')) {
    const m = l.trim().split(/\s+/);
    if (m.length === 3) sym[m[2].replace(/\.(lto_priv|\d+).*$/, '')] = parseInt(m[0], 16);
  }
  return { flash: fs.readFileSync(out + '.bin'), sym, warn };
}

function exec(b, set, op, f, ct, hist) {
  const flash = Buffer.from(b.flash);
  const need = n => { if (b.sym[n] === undefined) throw new Error('missing symbol ' + n); return b.sym[n] & 0xffff; };
  const put = (name, data) => { if (b.sym[name] !== undefined) data.copy(flash, b.sym[name]); };
  put('op_pgm', Buffer.from([op]));
  for (const k of Object.keys(f)) put(k, f[k]);
  const eeprom = new Uint8Array(1024).fill(255);
  const out = [];
  let pos = 0;
  const io = { eeprom, hist, put: v => out.push(v), get: () => ct[pos++], rewind: () => { pos = 0; } };
  if (ct && set === 512) eeprom.set(ct);
  if (ct && set === 768) {
    eeprom.set(ct.subarray(0, 1024));
    io.preload = { addr: need('g_ct_ovf'), data: ct.subarray(1024), at: need('main') };
  }
  const r = run(flash, io);
  const bytes = (n, len) => Buffer.from(r.M.slice(need(n), need(n) + len));
  let c;
  if (set === 512) c = Buffer.from(eeprom.slice(0, 768));
  else if (set === 768) c = op === 1 ? Buffer.concat([Buffer.from(eeprom), bytes('g_ct_ovf', 64)]) : null;
  else c = Buffer.from(out);
  const ret = op === 2 ? r.M[need('g_ret')] : 0;
  return { c, k: bytes('g_out', 32), ret, cyc: r.cyc, margin: r.minSP + 1 - need('__bss_end') };
}

const hex = s => Buffer.from(s, 'hex');
function inputs(set, t) {
  const kk = { 512: 2, 768: 3, 1024: 4 }[set];
  const f = {};
  if (t.ek) {
    f.pk_pgm = hex(t.ek);
    f.h_pgm = crypto.createHash('sha3-256').update(f.pk_pgm).digest();
  }
  if (t.m) f.m_pgm = hex(t.m);
  if (t.dk) {
    const dk = hex(t.dk), n = 384 * kk;
    f.sk_pgm = dk.subarray(0, n);
    f.pk_pgm = dk.subarray(n, 2 * n + 32);
    f.h_pgm = dk.subarray(2 * n + 32, 2 * n + 64);
    f.z_pgm = dk.subarray(2 * n + 64);
  }
  return f;
}

// "node run.js timing": same key, valid vs tampered; and explain the reject key
if (process.argv[2] === 'timing') {
  for (const set of [512, 768, 1024]) {
    const b = build(set, NEW, 'after');
    const tests = vec.find(g => g.parameterSet === `ML-KEM-${set}` && g.function === 'decapsulation').tests;
    const t = tests.find(x => x.reason === 'valid decapsulation');
    const good = hex(t.c), f = inputs(set, t);
    const row = [exec(b, set, 2, f, good)];
    for (const i of [0, good.length >> 1, good.length - 1]) {
      const bad = Buffer.from(good); bad[i] ^= 1;
      row.push(exec(b, set, 2, f, bad));
    }
    console.log(`ML-KEM-${set} cycles  valid=${row[0].cyc}  tampered(first,middle,last byte)=${row.slice(1).map(r => r.cyc - row[0].cyc)}  ret=${row.map(r => r.ret)}`);
  }
  process.exit(0);
}

// "node run.js where": which source lines run a different number of times?
if (process.argv[2] === 'where') {
  for (const set of [512, 768, 1024]) {
    const b = build(set, process.argv[3] ? path.resolve(process.argv[3]) : NEW, 'where');
    const tests = vec.find(g => g.parameterSet === `ML-KEM-${set}` && g.function === 'decapsulation').tests;
    const varying = new Set(), spreads = [];
    // 3 keys; per key 12 messages, each valid and tampered. Compare within a key
    // only: the public matrix (and so its timing) differs between keys.
    for (const t of tests.slice(0, 3)) {
      const f = inputs(set, t), hists = [], cycles = [];
      for (let n = 0; n < 12; n++) {
        f.m_pgm = crypto.createHash('sha256').update(`msg ${set} ${n}`).digest();
        const e = exec(b, set, 1, f);
        const bad = Buffer.from(e.c); bad[(n * 97) % bad.length] ^= 1 << (n & 7);
        for (const [c, want] of [[e.c, 0], [bad, 1]]) {
          const hist = new Uint32Array(16384);
          const d = exec(b, set, 2, f, c, hist);
          if (d.ret !== want) throw new Error('wrong accept/reject');
          hists.push(hist); cycles.push(d.cyc);
        }
      }
      for (let pc = 0; pc < 16384; pc++) if (hists.some(h => h[pc] !== hists[0][pc])) varying.add(pc);
      spreads.push(Math.max(...cycles) - Math.min(...cycles));
    }
    const pcs = [...varying].map(pc => '0x' + (pc * 2).toString(16));
    console.log(`ML-KEM-${set}: cycle spread per key = ${spreads.join(', ')}`);
    const where = {};
    if (pcs.length) {
      const out = cp.execFileSync(BIN + 'avr-addr2line.exe', ['-f', '-e', path.join(S, 'build', `where_${set}.elf`), ...pcs], { encoding: 'utf8' }).split(/\r?\n/);
      for (let i = 0; i + 1 < out.length; i += 2) {
        const key = `${out[i]}  ${out[i + 1].split(/[\\/]/).pop()}`;
        where[key] = (where[key] || 0) + 1;
      }
    }
    console.log(`ML-KEM-${set}: ${pcs.length} instructions vary`);
    for (const [k, n] of Object.entries(where)) console.log(`    ${n} x ${k}`);
  }
  process.exit(0);
}

// "node run.js encwhere": same strict check for ENCAPSULATION (secret = message)
if (process.argv[2] === 'encwhere') {
  for (const set of [512, 768, 1024]) {
    const b = build(set, NEW, 'encwhere');
    const tests = vec.find(g => g.parameterSet === `ML-KEM-${set}` && g.function === 'encapsulation').tests;
    const varying = new Set(), spreads = [];
    for (const t of tests.slice(0, 3)) {
      const f = inputs(set, t), hists = [], cycles = [];
      for (let n = 0; n < 24; n++) {
        f.m_pgm = n === 0 ? Buffer.alloc(32) : n === 1 ? Buffer.alloc(32, 255)
          : crypto.createHash('sha256').update(`msg ${set} ${n}`).digest();
        const hist = new Uint32Array(16384);
        cycles.push(exec(b, set, 1, f, undefined, hist).cyc);
        hists.push(hist);
      }
      for (let pc = 0; pc < 16384; pc++) if (hists.some(h => h[pc] !== hists[0][pc])) varying.add(pc);
      spreads.push(Math.max(...cycles) - Math.min(...cycles));
    }
    console.log(`ML-KEM-${set} ENC: cycle spread per key = ${spreads.join(', ')}; ${varying.size} instructions vary`);
    if (varying.size) {
      const out = cp.execFileSync(BIN + 'avr-addr2line.exe', ['-f', '-e', path.join(S, 'build', `encwhere_${set}.elf`),
        ...[...varying].map(pc => '0x' + (pc * 2).toString(16))], { encoding: 'utf8' }).split(/\r?\n/);
      const where = {};
      for (let i = 0; i + 1 < out.length; i += 2) {
        const key = `${out[i]}  ${out[i + 1].split(/[\\/]/).pop()}`;
        where[key] = (where[key] || 0) + 1;
      }
      for (const [k, n] of Object.entries(where)) console.log(`    ${n} x ${k}`);
    }
  }
  process.exit(0);
}

// "node run.js ct [dir]": one key, many messages. Do dec cycles depend on them?
if (process.argv[2] === 'ct') {
  const root = process.argv[3] ? path.resolve(process.argv[3]) : NEW;
  for (const set of [512, 768, 1024]) {
    const b = build(set, root, 'ct');
    const t = vec.find(g => g.parameterSet === `ML-KEM-${set}` && g.function === 'decapsulation').tests[0];
    const f = inputs(set, t), valid = [], tampered = [];
    for (let n = 0; n < 16; n++) {
      f.m_pgm = crypto.createHash('sha256').update(`msg ${set} ${n}`).digest();   // fixed, repeatable
      const e = exec(b, set, 1, f);
      const d = exec(b, set, 2, f, e.c);
      if (d.ret !== 0 || !d.k.equals(e.k)) throw new Error('round trip failed');
      const bad = Buffer.from(e.c); bad[(n * 97) % bad.length] ^= 1 << (n & 7);
      const r = exec(b, set, 2, f, bad);
      if (r.ret !== 1) throw new Error('tamper not rejected');
      valid.push(d.cyc); tampered.push(r.cyc);
    }
    const all = valid.concat(tampered);
    console.log(`ML-KEM-${set}: 16 valid + 16 tampered, cycles ${Math.min(...all)}..${Math.max(...all)}  spread=${Math.max(...all) - Math.min(...all)}`);
  }
  process.exit(0);
}

// "node run.js testdata": what each real sketch should print with its own keys
if (process.argv[2] === 'testdata') {
  const files = { 512: 'k512_m5_testdata.h', 768: 'k768_testdata.h', 1024: 'k1024_testdata.h' };
  for (const set of [512, 768, 1024]) {
    const text = fs.readFileSync(path.join(NEW, DIRS[set], files[set]), 'utf8');
    const arr = n => {
      const body = text.match(new RegExp(n + '\\s*\\[[^\\]]*\\]\\s*PROGMEM\\s*=\\s*\\{([^}]*)\\}'))[1];
      return Buffer.from(body.replace(/\/\/.*|\/\*[\s\S]*?\*\//g, '').split(',').map(s => s.trim()).filter(Boolean).map(Number));
    };
    const f = { pk_pgm: arr('pk_pgm'), sk_pgm: arr('sk_pgm'), h_pgm: arr('H_pk_pgm'), z_pgm: arr('z_pgm'), m_pgm: arr('m_kem') };
    const b = build(set, NEW, 'after');
    const e = exec(b, set, 1, f);
    const d = exec(b, set, 2, f, e.c);
    const x = (buf, a, n) => buf.subarray(a, a + n).toString('hex').toUpperCase();
    console.log(`ML-KEM-${set}: K=${x(e.k, 0, 8)} match=${e.k.equals(d.k)} ret=${d.ret} ct[0..7]=${x(e.c, 0, 8)}` +
      (set === 768 ? ` ct[960..967]=${x(e.c, 960, 8)} ovf[0..7]=${x(e.c, 1024, 8)}` : ''));
    // full values, to compare with what the real board printed
    const bad = Buffer.from(e.c); bad[0] ^= 1;
    const rej = crypto.createHash('shake256', { outputLength: 32 }).update(f.z_pgm).update(bad).digest();
    const bssEnd = b.sym.__bss_end & 0xffff;
    console.log(`    K full      = ${x(e.k, 0, 32)}`);
    console.log(`    K_bad (ct[0] bit 0 flipped) = ${x(rej, 0, 32)}`);
    console.log(`    harness stack depth: enc ${0x900 - bssEnd - e.margin} B, dec ${0x900 - bssEnd - d.margin} B`);
    if (process.argv[3] === 'full') console.log(x(e.c, 0, e.c.length).match(/.{1,32}/g).join('\n'));
  }
  process.exit(0);
}

for (const set of [512, 768, 1024]) {
  const group = fn => vec.find(g => g.parameterSet === `ML-KEM-${set}` && g.function === fn).tests;
  for (const [tag, root] of [['before', path.join(S, 'orig')], ['after', NEW]]) {
    const b = build(set, root, tag);
    let okC = 0, okK = 0, margin = 9999;
    const enc = group('encapsulation').slice(0, N);
    for (const t of enc) {
      const r = exec(b, set, 1, inputs(set, t));
      okC += r.c.equals(hex(t.c)); okK += r.k.equals(hex(t.k));
      margin = Math.min(margin, r.margin);
    }
    console.log(`ML-KEM-${set} ${tag.padEnd(6)} shift/overflow warnings=${b.warn}  ENC: ciphertext ${okC}/${enc.length}  key ${okK}/${enc.length}`);
    const dec = group('decapsulation').slice(0, Math.max(N, 10));
    const tally = {};
    for (const t of dec) {
      const r = exec(b, set, 2, inputs(set, t), hex(t.c));
      const x = tally[t.reason] = tally[t.reason] || { ok: 0, n: 0, rej: 0, cy: [] };
      x.n++; x.ok += r.k.equals(hex(t.k)); x.rej += r.ret; x.cy.push(r.cyc);
      margin = Math.min(margin, r.margin);
    }
    for (const [reason, x] of Object.entries(tally))
      console.log(`    DEC "${reason}": key ${x.ok}/${x.n}  rejected ${x.rej}/${x.n}  cycles ${Math.min(...x.cy)}..${Math.max(...x.cy)}`);
    console.log(`    smallest stack margin ${margin} B`);
  }
}
