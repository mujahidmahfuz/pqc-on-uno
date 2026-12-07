// Minimal ATmega328P core: enough to run the KEM code. Unknown opcode = throw.
'use strict';

function run(flash, io) {
  const op = new Uint16Array(16384);
  for (let i = 0; i < flash.length; i++) op[i >> 1] |= flash[i] << (8 * (i & 1));
  const M = new Uint8Array(0x900);           // regs, I/O, 2KB SRAM
  const ee = io.eeprom;
  const pre = io.preload;                    // RAM bytes to load on reaching main
  let pc = 0, cyc = 0, minSP = 0x8ff;
  let C = 0, Z = 0, N = 0, V = 0, S = 0, H = 0, T = 0, I = 0;
  let sp = 0x8ff;

  const sreg = () => C | Z << 1 | N << 2 | V << 3 | S << 4 | H << 5 | T << 6 | I << 7;
  const setSreg = v => { C = v & 1; Z = v >> 1 & 1; N = v >> 2 & 1; V = v >> 3 & 1; S = v >> 4 & 1; H = v >> 5 & 1; T = v >> 6 & 1; I = v >> 7; };
  function rd(a) {
    if (a === 0x5d) return sp & 255;
    if (a === 0x5e) return sp >> 8;
    if (a === 0x5f) return sreg();
    if (a === 0xc0) return M[a] | 0x60;       // UART: always ready to send
    if (a === 0x46) return (cyc >> 6) & 255;  // TCNT0, so delay() finishes
    if (a === 0xc6) return io.get();
    if (a > 0x8ff) throw new Error('read outside RAM ' + a.toString(16));
    return M[a];
  }
  function wr(a, v) {
    v &= 255;
    if (a === 0x5d) { sp = (sp & 0xff00) | v; return; }
    if (a === 0x5e) { sp = (sp & 0xff) | v << 8; return; }
    if (a === 0x5f) { setSreg(v); return; }
    if (a === 0xc6) { io.put(v); return; }
    if (a === 0xc7) { io.rewind(); return; }
    if (a === 0x3f) {                          // EECR
      const addr = (M[0x41] | M[0x42] << 8) & 1023;
      if (v & 1) M[0x40] = ee[addr];
      if (v & 2) ee[addr] = M[0x40];
      M[a] = v & ~3;
      return;
    }
    if (a > 0x8ff) throw new Error('write outside RAM ' + a.toString(16));
    M[a] = v;
  }
  const push = v => { M[sp--] = v; if (sp < minSP) minSP = sp; };
  const pop = () => M[++sp];
  const pair = r => M[r] | M[r + 1] << 8;
  const setPair = (r, v) => { M[r] = v & 255; M[r + 1] = v >> 8 & 255; };
  const two = w => (w & 0xfe0f) === 0x9000 || (w & 0xfe0f) === 0x9200 || (w & 0xfe0e) === 0x940c || (w & 0xfe0e) === 0x940e;
  const skip = () => { const n = two(op[pc]) ? 2 : 1; pc += n; cyc += n; };

  function add(d, r, c) {
    const s = d + r + c, x = s & 255;
    H = ((d & 15) + (r & 15) + c) >> 4 & 1; C = s >> 8;
    V = (~(d ^ r) & (d ^ x)) >> 7 & 1; N = x >> 7; Z = x === 0 ? 1 : 0; S = N ^ V;
    return x;
  }
  function sub(d, r, c, keepZ) {
    const s = d - r - c, x = s & 255;
    H = ((d & 15) - (r & 15) - c) < 0 ? 1 : 0; C = s < 0 ? 1 : 0;
    V = ((d ^ r) & (d ^ x)) >> 7 & 1; N = x >> 7; Z = x === 0 ? (keepZ ? Z : 1) : 0; S = N ^ V;
    return x;
  }
  const logic = x => { V = 0; N = x >> 7; Z = x === 0 ? 1 : 0; S = N; return x; };
  const mul = (v, frac) => { v &= 0xffff; C = v >> 15; if (frac) v = (v << 1) & 0xffff; Z = v === 0 ? 1 : 0; setPair(0, v); cyc += 1; };
  const s8 = v => v << 24 >> 24;

  for (;;) {
    if (io.done) return { M, cyc, minSP };
    if (cyc > 3e9) throw new Error('timeout');
    if (io.irq && I) {                         // optional: one interrupt source
      const vec = io.irq(cyc);                 // word address of the vector, or 0
      if (vec) { push(pc & 255); push(pc >> 8); I = 0; pc = vec; cyc += 4; }
    }
    if (pre && pc === pre.at >> 1) M.set(pre.data, pre.addr);
    if (io.hist) io.hist[pc]++;              // times each instruction ran
    const w = op[pc++]; cyc++;
    const d = w >> 4 & 31, r = (w & 15) | (w >> 5 & 16);
    const top = w >> 12;
    if (top === 0) {
      if (w === 0) continue;
      const k = w >> 8 & 15;
      if (k === 1) { setPair((w >> 4 & 15) * 2, pair((w & 15) * 2)); continue; }
      if (k === 2) { mul(s8(M[16 + (w >> 4 & 15)]) * s8(M[16 + (w & 15)])); continue; }
      if (k === 3) {
        const a = M[16 + (w >> 4 & 7)], b = M[16 + (w & 7)], t = (w >> 6 & 2) | (w >> 3 & 1);
        if (t === 0) mul(s8(a) * b); else if (t === 1) mul(a * b, true);
        else if (t === 2) mul(s8(a) * s8(b), true); else mul(s8(a) * b, true);
        continue;
      }
      const g = w >> 10 & 3;
      if (g === 1) sub(M[d], M[r], C, true);
      else if (g === 2) M[d] = sub(M[d], M[r], C, true);
      else if (g === 3) M[d] = add(M[d], M[r], 0);
      else throw new Error('op ' + w.toString(16));
    } else if (top === 1) {
      const g = w >> 10 & 3;
      if (g === 0) { if (M[d] === M[r]) skip(); }
      else if (g === 1) sub(M[d], M[r], 0);
      else if (g === 2) M[d] = sub(M[d], M[r], 0);
      else M[d] = add(M[d], M[r], C);
    } else if (top === 2) {
      const g = w >> 10 & 3;
      if (g === 0) M[d] = logic(M[d] & M[r]);
      else if (g === 1) M[d] = logic(M[d] ^ M[r]);
      else if (g === 2) M[d] = logic(M[d] | M[r]);
      else M[d] = M[r];
    } else if ((top >= 3 && top <= 7) || top === 14) {
      const h = 16 + (w >> 4 & 15), K = (w & 15) | (w >> 4 & 240);
      if (top === 3) sub(M[h], K, 0);
      else if (top === 4) M[h] = sub(M[h], K, C, true);
      else if (top === 5) M[h] = sub(M[h], K, 0);
      else if (top === 6) M[h] = logic(M[h] | K);
      else if (top === 7) M[h] = logic(M[h] & K);
      else M[h] = K;
    } else if (top === 8 || top === 10) {      // LDD / STD with Y or Z + q
      const q = (w & 7) | (w >> 7 & 24) | (w >> 8 & 32);
      const a = pair(w & 8 ? 28 : 30) + q; cyc++;
      if (w & 0x200) wr(a, M[d]); else M[d] = rd(a);
    } else if (top === 9) {
      const g = w >> 9 & 7;
      if (g === 0 || g === 1) {                // LD / ST / LPM / PUSH / POP
        const m = w & 15, store = g === 1; cyc++;
        if (m === 0) { const a = op[pc++]; if (store) wr(a, M[d]); else M[d] = rd(a); }
        else if (!store && (m === 4 || m === 5)) { const z = pair(30); M[d] = flash[z] || 0; if (m === 5) setPair(30, z + 1); cyc++; }
        else if (m === 15) { if (store) push(M[d]); else M[d] = pop(); }
        else {
          const base = (m === 1 || m === 2) ? 30 : (m === 9 || m === 10) ? 28 : (m >= 12 && m <= 14) ? 26 : -1;
          if (base < 0) throw new Error('op ' + w.toString(16));
          const mode = m & 3;                  // 0 plain, 1 post-inc, 2 pre-dec
          let a = pair(base);
          if (mode === 2) { a = (a - 1) & 0xffff; setPair(base, a); }
          if (store) wr(a, M[d]); else M[d] = rd(a);
          if (mode === 1) setPair(base, a + 1);
        }
      } else if (g === 2) {                    // one-operand, jumps, misc
        const m = w & 15, x = M[d];
        if (m === 0) { M[d] = logic(~x & 255); C = 1; }
        else if (m === 1) M[d] = sub(0, x, 0);
        else if (m === 2) M[d] = ((x << 4) | (x >> 4)) & 255;
        else if (m === 3) { const y = (x + 1) & 255; V = y === 128 ? 1 : 0; N = y >> 7; Z = y === 0 ? 1 : 0; S = N ^ V; M[d] = y; }
        else if (m === 5 || m === 6 || m === 7) {
          const y = (x >> 1) | (m === 5 ? x & 128 : m === 7 ? C << 7 : 0);
          C = x & 1; N = y >> 7; Z = y === 0 ? 1 : 0; V = N ^ C; S = N ^ V; M[d] = y;
        }
        else if (m === 10) { const y = (x - 1) & 255; V = y === 127 ? 1 : 0; N = y >> 7; Z = y === 0 ? 1 : 0; S = N ^ V; M[d] = y; }
        else if (m >= 12) {                    // JMP / CALL
          const a = op[pc++]; cyc += 2;
          if (m >= 14) { push(pc & 255); push(pc >> 8); cyc++; }
          pc = a;
        }
        else if (w === 0x9508 || w === 0x9518) { const hi = pop(); pc = hi << 8 | pop(); cyc += 3; if (w === 0x9518) I = 1; }
        else if (w === 0x9409) { pc = pair(30); cyc++; }
        else if (w === 0x9509) { push(pc & 255); push(pc >> 8); pc = pair(30); cyc += 2; }
        else if (w === 0x9598) return { M, cyc, minSP };   // BREAK = done
        else if (w === 0x95c8) { M[0] = flash[pair(30)] || 0; cyc += 2; }
        else if ((w & 0xff8f) === 0x9408) setSreg(sreg() | 1 << (w >> 4 & 7));
        else if ((w & 0xff8f) === 0x9488) setSreg(sreg() & ~(1 << (w >> 4 & 7)));
        else throw new Error('op ' + w.toString(16));
      } else if (g === 3) {                    // ADIW / SBIW
        const p = 24 + (w >> 4 & 3) * 2, K = (w & 15) | (w >> 2 & 48), x = pair(p); cyc++;
        const minus = w & 0x100, y = (minus ? x - K : x + K) & 0xffff;
        if (minus) { V = (x & ~y) >> 15 & 1; C = (y & ~x) >> 15 & 1; }
        else { V = (~x & y) >> 15 & 1; C = (~y & x) >> 15 & 1; }
        N = y >> 15; Z = y === 0 ? 1 : 0; S = N ^ V; setPair(p, y);
      } else if (g === 4 || g === 5) {         // CBI SBIC SBI SBIS
        const a = 0x20 + (w >> 3 & 31), bit = 1 << (w & 7), m = w >> 8 & 3;
        if (m === 0) wr(a, rd(a) & ~bit);
        else if (m === 2) wr(a, rd(a) | bit);
        else if (!!(rd(a) & bit) === (m === 3)) skip();
      } else mul(M[d] * M[r]);                 // MUL
    } else if (top === 11) {                   // IN / OUT
      const a = 0x20 + ((w & 15) | (w >> 5 & 48));
      if (w & 0x800) wr(a, M[d]); else M[d] = rd(a);
    } else if (top === 12 || top === 13) {     // RJMP / RCALL
      const k = (w & 0xfff) << 20 >> 20; cyc++;
      if (top === 13) { push(pc & 255); push(pc >> 8); cyc++; }
      pc = (pc + k) & 0x3fff;
    } else {                                   // branches, bit ops
      const b = w & 7, g = w >> 9 & 7;
      if (g < 4) {
        const bit = sreg() >> b & 1, want = g < 2 ? 1 : 0;
        if (bit === want) { pc += (w >> 3 & 127) << 25 >> 25; cyc++; }
      } else if (g === 4) M[d] = T ? M[d] | 1 << b : M[d] & ~(1 << b);
      else if (g === 5) T = M[d] >> b & 1;
      else if ((M[d] >> b & 1) === (g === 7 ? 1 : 0)) skip();
    }
  }
}
module.exports = run;
