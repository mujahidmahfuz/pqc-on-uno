// node sim_live.js <sketch.ino.elf>
// Runs the compiled sketch in the emulator with its serial port on stdin/stdout.
// Whenever the sketch prints '?', 32 bytes are taken from stdin and delivered
// through the real receive interrupt. Used by live_exchange.py --sim.
'use strict';
const fs = require('fs'), cp = require('child_process');
const run = require('../../../tools/mlkem_nist_test/emu.js');
const BIN = process.env.LOCALAPPDATA + '/Arduino15/packages/arduino/tools/avr-gcc/7.3.0-atmel3.6.1-arduino7/bin/';

const CHUNK = 32;
const RX_VECTOR = 0x24;          // USART receive complete, ATmega328P
const CYCLES_PER_BYTE = 1389;    // 115200 baud at 16 MHz

const elf = process.argv[2];
cp.execFileSync(BIN + 'avr-objcopy.exe', ['-O', 'binary', '-R', '.eeprom', elf, elf + '.sim.bin']);

const queue = [];
let next = 0;

function readChunk() {
  const buf = Buffer.alloc(CHUNK);
  let got = 0;
  while (got < CHUNK) {
    let n = 0;
    try { n = fs.readSync(0, buf, got, CHUNK - got); }
    catch (e) { if (e.code === 'EAGAIN') continue; if (e.code === 'EOF') process.exit(0); throw e; }
    if (n === 0) process.exit(0);
    got += n;
  }
  queue.push(...buf);
}

const io = {
  eeprom: new Uint8Array(1024).fill(255),
  put(v) {
    fs.writeSync(1, Buffer.from([v]));
    if (v === 63) readChunk();           // '?'
  },
  get: () => queue.shift(),
  rewind() {},
  irq(cyc) {
    if (!queue.length || cyc < next) return 0;
    next = cyc + CYCLES_PER_BYTE;
    return RX_VECTOR;
  },
};
run(fs.readFileSync(elf + '.sim.bin'), io);
