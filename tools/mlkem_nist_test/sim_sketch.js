// Run a REAL compiled Arduino sketch in the emulator and show its Serial output.
//   node sim_sketch.js <file.ino.elf> <text that marks the end of the run>
// No interrupts are simulated, so millis() stays 0 and the real board uses a
// little MORE stack than reported here.
'use strict';
const fs = require('fs'), cp = require('child_process');
const run = require('./emu.js');

const [elf, endMark] = process.argv.slice(2);
const BIN = process.env.LOCALAPPDATA + '\\Arduino15\\packages\\arduino\\tools\\avr-gcc\\7.3.0-atmel3.6.1-arduino7\\bin\\';
const bin = elf + '.sim.bin';
cp.execFileSync(BIN + 'avr-objcopy.exe', ['-O', 'binary', '-R', '.eeprom', elf, bin]);
const bssEnd = parseInt(cp.execFileSync(BIN + 'avr-nm.exe', [elf], { encoding: 'utf8' })
  .split('\n').find(l => / __bss_end/.test(l)), 16) & 0xffff;

let text = '';
const saved = process.env.EEPROM_FILE;
const io = {
  // set EEPROM_FILE to keep EEPROM between runs (= pressing reset)
  eeprom: saved && fs.existsSync(saved) ? new Uint8Array(fs.readFileSync(saved)) : new Uint8Array(1024).fill(255),
  put(v) {
    text += String.fromCharCode(v);
    const at = text.indexOf(endMark);
    if (at >= 0 && text.indexOf('\n', at) >= 0) io.done = true;
  },
};
let r;
try { r = run(fs.readFileSync(bin), io); }
catch (e) { console.log(Buffer.from(text, 'latin1').toString('utf8')); throw e; }
console.log(Buffer.from(text, 'latin1').toString('utf8'));
if (saved) fs.writeFileSync(saved, io.eeprom);
console.log(`[sim] lowest free stack = ${r.minSP + 1 - bssEnd} B (negative = overflow, without interrupts)`);
