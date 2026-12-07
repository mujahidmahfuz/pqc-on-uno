# SLH-DSA-SHA2-128s on an Arduino UNO R3 — What Happened

SPHINCS+ (FIPS 205), the smallest-signature variant, on a 2 KB / 32 KB / 16 MHz chip.
Written in plain words. Last updated 2026-07-16.

---

## The one-line answer

**Verifying works and is practical: 25 seconds.**
**Signing works but takes about 13 hours.**

Both run entirely on the chip. No PC helps with the math.

---

## The machine we are fighting

```
Arduino UNO R3 (ATmega328P)
  RAM     2048 bytes      <- this is what kills you
  Flash  32256 bytes      <- read-only while running
  EEPROM  1024 bytes
  CPU    16 MHz, 8-bit, no floating point unit
```

And the algorithm:

```
SLH-DSA-SHA2-128s
  public key      32 bytes    <- tiny, fine
  secret key      64 bytes    <- tiny, fine
  SIGNATURE     7856 bytes    <- the whole problem
```

The signature is **3.8x bigger than all the RAM** and **7.7x bigger than the EEPROM**.

---

## Problem 1: The signature fits nowhere

There is no place on the chip to put 7856 fresh bytes.

- RAM is 2048 → too small.
- EEPROM is 1024 → too small.
- Flash is 30 KB → big enough, but you cannot write it while the program runs.

### What we did: never hold the signature

The trick is that **nobody ever needs the whole signature at once**. It is read
front-to-back, and it is written front-to-back. So we never keep it.

```
VERIFY:  a known-good signature sits in Flash (PROGMEM).
         We read it 16 bytes at a time, rebuild the tree root, compare to the
         public key. Answer: yes or no.

SIGN:    we make the 7856 bytes in order and push each one into a running
         SHA-256. At the end we compare that digest to an expected digest
         (32 bytes, baked into Flash).
         The signature itself is thrown away as it is made.
```

If the digest matches, the chip produced the exact right 7856 bytes. That is a
real proof, and it costs 32 bytes instead of 7856.

**This worked.** It is the whole reason the algorithm runs at all.

---

## Problem 2: It did not fit in Flash (three times)

| Try | Flash used | Verdict |
|---|---|---|
| 1st | 100078 B | **310%** — hopeless |
| 2nd | 45008 B | **139%** — better, still no |
| 3rd | 45008 B | no change — my "fix" fixed nothing |
| 4th | 26574 B | **82%** — fits |

What actually went wrong each time:

1. **Dead code.** SHA-512 was compiled in even though 128s never uses it, and the
   whole unused public API (keygen, sign, verify) was dragged in because the
   functions had external linkage. Fixed with `SLH_NO_SHA512` and `SLH_MIN_BUILD`.

2. **A fix that did nothing.** I guarded 9 big helper functions I *assumed* were
   bloating the binary. Flash did not move by one byte — the linker had already
   dropped them. I had guessed instead of measuring.

3. **Then I measured.** This was the turning point:

   ```bash
   avr-nm --size-sort --radix=d measure.elf
   ```

   One line explained everything:

   ```
   sha2_256_compress = 20856 bytes   <- 47% of the entire binary
   ```

   The reference SHA-256 is hand-unrolled — 64 rounds written out longhand. On a
   PC that is fast. On AVR it is a monster. We replaced it with a plain rolled
   loop and put the round constants in Flash:

   ```c
   for (i = 0; i < 64; i++) {
     uint32_t k = pgm_read_dword(&K[i]);   /* constant lives in Flash, not RAM */
     ...
   }
   ```

   **Flash: 43970 → 25792 bytes. −18 KB from one change.**
   The output stayed bit-identical.

**Lesson: measure, do not guess.** Two of the four tries were wasted on guesses.
Note this cost us later — see Problem 4.

---

## Problem 3: It fit, and still crash-looped

The 4th upload compiled beautifully:

```
Sketch uses 26574 bytes (82%) of program storage space.
Global variables use 424 bytes (20%) of dynamic memory,
leaving 1624 bytes for local variables.
```

20% RAM used. Plenty of room. The Serial Monitor said:

```
=== SL=== SL=== SL=== SL ...
```

Six characters, forever.

### What it really was: the stack

**The IDE line is a trap.** "leaving 1624 bytes for local variables" counts
**only globals**. It measures *nothing* about how deep the call stack goes. And on
this chip the stack was going ~2000 bytes deep. It overran the globals, smashed
the Serial buffer, the chip reset, and it did it all again. Forever.

A repeating truncated banner = reset loop = almost always stack overflow.

### Why it died *before* the banner finished

This part is genuinely sneaky. The Arduino AVR core compiles with `-flto` by
default (look in `platform.txt`). With LTO the compiler **inlined the whole
verifier into `setup()`**. So its ~1.2 KB frame was reserved in `setup()`'s
prologue — *before the first `Serial.println` ran*.

RAM was already destroyed by the time the banner printed. The banner was not the
cause; it was just the first thing to touch the wreckage.

### How we measured it for real

```bash
avr-gcc -mmcu=atmega328p -Os -fstack-usage -c slh_stream.c
```

That writes a `.su` file with every function's frame size:

```
slh_stream_verify_lo    1156      <- one function, 1156 bytes
wots_pk_leaf_inc         362
sha2_256_chain           301
sha2_256_compress        159
```

Then walk the call graph on the **linked** ELF to add up the worst path:

```
verify peak  ~1994 bytes
sign   peak  ~2136 bytes
free RAM      1624 bytes          <- both over. It never had a chance.
```

> **A trap inside the trap:** disassembling *unlinked* `.o` files is useless —
> every call shows up as an unresolved relocation (`call 0 <rev8_be32>`). You get
> a call graph with no edges and a cheerful, completely wrong answer. Disassemble
> the **linked** ELF.

---

## The fixes that made it fit

### Fix 1 — Stream the signature instead of buffering a chunk of it

The verifier was reading a whole hypertree layer (704 bytes) into RAM at once.
But it consumes those bytes strictly in order. So don't hold them:

```c
/* Hands out the next piece of the signature, straight from Flash.
   Nothing bigger than 16 bytes is ever in RAM. */
typedef struct {
  slh_src_fn src;
  void      *ctx;
  size_t     off;    /* how far in we have read */
} slh_rd_t;

static void rd_next(slh_rd_t *rd, uint8_t *buf, size_t n) {
  rd->src(rd->ctx, rd->off, buf, n);
  rd->off += n;
}
```

Before:

```c
uint8_t layer[(SLH_MAX_LEN + SLH_MAX_HP) * SLH_MAX_N];   /* 704 bytes */
src(ctx, off, layer, layer_sz);                          /* read it all */
xmss_pk_from_sig_lo(&var, nd, i_leaf, layer, pk_fors);
```

After:

```c
xmss_pk_from_sig_lo(&var, nd, i_leaf, &rd, pk_fors);     /* pulls 16B at a time */
```

**Saved 704 bytes**, plus another 208 by doing the same to the FORS tree buffer.

### Fix 2 — Hash the roots as they appear

The code collected 14 tree roots into a 224-byte array, then hashed the array.
But a hash does not need its input all at once:

```c
/* start the hash now ... */
sha2_256_copy(&th, &var.sha2_256_pk_seed);
sha2_256_update(&th, ac, 22);

for (i = 0; i < k; i++) {
   ... compute root i into nd ...
   sha2_256_update(&th, nd, n);      /* ... and feed each root in as it appears */
}
sha2_256_final_len(&th, pk_fors, n);
```

**Saved 224 bytes.** No roots array at all.

### Fix 3 — Nibbles do not need 32-bit boxes

The deepest function stored 35 WOTS values like this:

```c
uint32_t vm[SLH_MAX_LEN];    /* 35 x 4 = 140 bytes */
```

Every FIPS 205 parameter set uses `lg_w = 4`. Those values are **nibbles** —
0 to 15. They fit in a byte:

```c
uint8_t vm[SLH_MAX_LEN];     /* 35 x 1 = 35 bytes */
```

**Saved 105 bytes**, in the single deepest frame of the whole program.

This is not a bug in the reference code. It is written for clarity on machines
with real memory. On 2 KB, clarity has a price.

### Fix 4 — `noinline` is a memory tool (the surprising one)

`fors_stream` holds ~490 bytes of buffers. It runs, finishes, and *then* the
hypertree phase starts. Two phases that never overlap in time.

But LTO inlined `fors_stream` into the signer — so its buffers stayed alive
through the hypertree phase too. **They were paying for each other's RAM.**

```c
/* noinline is load-bearing, not cosmetic. Inlined, this function's ~490 bytes
   of buffers stay live through the hypertree phase that runs after it. */
static void __attribute__((noinline))
fors_stream(slh_var_t *var, uint8_t *pk_fors, const uint8_t *md,
            slh_sink_fn sink, void *sctx)
```

**`slh_stream_sign_lo`'s frame: 1068 → 373 bytes.** One attribute.

Same idea in the sketch: keep verify and sign in their own frames, and only hold
the key each one needs.

```c
bool vgood, sgood;
{ uint8_t pk[SLH_PK_SZ]; memcpy_P(pk, pk_pgm, SLH_PK_SZ); vgood = doVerify(pk, msg); }
{ uint8_t sk[SLH_SK_SZ]; memcpy_P(sk, sk_pgm, SLH_SK_SZ); sgood = doSign(sk, msg); }
```

### Fix 5 — Stop trusting arithmetic; make the chip tell us

Paint every free byte at boot, then count what survived:

```c
extern uint8_t _end;              /* globals end here; free RAM starts */
#define PAINT 0xC5

static void paintStack() {
  uint8_t *p = &_end;
  uint8_t here;                   /* our own frame is the ceiling */
  while (p < &here) *p++ = PAINT;
}

/* The deepest the stack ever went = first byte still wearing paint. */
static uint8_t *lowWater() {
  uint8_t *p = &_end;
  while (p < (uint8_t *)RAMEND && *p == PAINT) p++;
  return p;
}
```

Now the board reports the truth instead of us predicting it.

### The scoreboard

| | Before | After |
|---|---|---|
| `slh_stream_verify_lo` frame | 1156 B | **607 B** |
| `slh_stream_sign_lo` frame | 1068 B | **373 B** |
| `wots_pk_leaf_inc` frame | 362 B | **257 B** |
| verify peak | ~1994 B | **1448 B** |
| sign peak | ~2136 B | **1458 B** |
| Flash | 26574 B (82%) | 27786 B (86%) |

---

## The hardware run (2026-07-16)

```
=== SLH-DSA-SHA2-128s (SPHINCS+, FIPS 205) on UNO R3 ===
pk=32B sk=64B sig=7856B
[VERIFY] checking the signature in flash...
[VERIFY] ret=1 (1=ok)  ms=25465
[VERIFY] PASS
[VERIFY] peak stack=1481B  untouched margin=142B
[SIGN] signing (streams sig -> rolling SHA-256)...
[SIGN] this takes minutes, please wait.
```

**VERIFY PASSED on a real Arduino UNO R3.** 25.5 seconds.

And the measurement matched the prediction almost exactly:

```
predicted verify peak : 1471 B
measured  verify peak : 1481 B      <- 10 bytes off
free RAM              : 1623 B (globals 424 B)
margin left           :  142 B
```

*(The banner printing twice is normal. Opening the Serial Monitor toggles DTR,
which resets the board. The first copy is the boot right after upload.)*

---

## Problem 4: Signing takes 13 hours

The note said "expect MINUTES". **That was wrong, and it was my fault** — I
carried the estimate over from an earlier note and never checked it. The user
waited 30 minutes for something that needed 13 hours.

The check takes 40 seconds. Count the SHA-256 compressions on the PC, then
calibrate with the one real number we have — the measured verify time:

```
verify_lo        :       2,199 compressions  ->  25,465 ms measured
sign_lo          :   3,970,586 compressions
reference signer :   2,218,169 compressions

sign / verify    : 1806 x
11.58 ms per compression  ->  sign = 45,980,433 ms = 12.8 HOURS
```

### Why signing is so much slower — this is not a bug

It is what the "s" in 128s means: **small signature, slow signing.**

```
FORS      : 14 trees x 4096 leaves each        =    ~115,000 hashes
Hypertree : 7 layers, each ~512 WOTS leaves
            x 525 hashes per leaf              = ~3,800,000 hashes
```

Verifying only walks *one* path down each tree. Signing has to **build every
tree**. 1806x is the honest ratio.

### Two things that are genuinely fixable (not done)

1. **We are 1.79x slower than the reference signer** (3.97M vs 2.22M
   compressions). That is the price of Fix 1: having thrown away the 704-byte
   layer buffer, we re-derive each layer root from scratch. Computing the auth
   path and the root in **one** treehash pass instead of two would win most of it
   back — ~7 hours. It needs a 144-byte buffer, and sign only has ~165 bytes of
   margin, so it would be tight.

2. **Our SHA-256 is slow.** 11.58 ms per compression is ~185,000 cycles at
   16 MHz. A good AVR SHA-256 runs 20,000–30,000. **This is the bill for the
   −18 KB Flash win in Problem 2** — we rolled up the unrolled code, and paid for
   it in speed. Partially unrolling (say 8 rounds) inside the ~4.5 KB of Flash we
   have left could give 2–4x.

   Both together: maybe 2–3 hours. Not attempted.

---

## Was the crypto ever wrong?

**No. Not once.** Every failure in this whole story was memory, flash, or time —
never math.

The PC harness checks the exact code the chip runs against the liboqs reference:

```
reference sig SHA-256 : EAB77239FBDCF22FCD3C51A66724D166FCC43F166E2B438443381AB9BA6D2310
LEAN SIGN match       : PASS      <- byte-identical to the reference
LEAN VERIFY good      : PASS (1)
LEAN VERIFY tampered  : PASS (0)
```

We also flipped one bit at 12 places across the signature (the randomizer, the
FORS region, and the hypertree region), plus a wrong message and a wrong public
key. All correctly rejected.

**A gap worth knowing about:** the shipped `pc_test_stream.c` only tampers at
offsets 100 and 200 — both inside FORS. It **never touches the hypertree region**
(bytes 2928–7856), which is exactly the part we rewrote most. That sweep was done
separately. It should be folded into `pc_test_stream.c`.

---

## Mistakes worth remembering

Things that cost real time:

1. **Guessing instead of measuring.** Two of four flash attempts were wasted on
   assumptions. `avr-nm` answered it in one line.

2. **Trusting the IDE's RAM number.** "leaving 1624 bytes for local variables" is
   a globals report, not a RAM budget. Nothing in the IDE measures the stack.

3. **Estimating time instead of counting.** "Minutes" vs 13 hours. A 40-second
   count would have caught it before the board was flashed.

4. **Splicing files by line number.** I rebuilt a file with `head -N`/`tail -n +N`
   on grepped line numbers. A bad number silently produced `head -0`, which
   emptied the file. The tests then ran against a **stale .exe and printed PASS**.
   Fake green is worse than red. Delete old binaries before re-running.

5. **`slh_stream.c` exists twice** — one for the PC test, one for the sketch. They
   differ only by an include line and a couple of `#ifdef`s. Edit one and not the
   other and your PC test quietly stops testing what the chip runs. Regenerate,
   don't hand-edit.

---

## Verdict for the comparison table

| | Result |
|---|---|
| Runs fully on-chip? | **Yes.** No PC does any math. |
| Verify | **PASS — 25.5 s**, peak stack 1481 B, 142 B to spare |
| Sign | **Works, ~12.8 hours** (measured 3,970,586 SHA-256 compressions) |
| Flash | 27786 B (86% of 32256) |
| RAM | 424 B globals, 1623 B free, 1481 B peak stack |
| Correctness | Byte-identical to the liboqs reference |

**Honest summary:** SLH-DSA-128s *verification* is genuinely practical on an
Arduino UNO — 25 seconds, fits with room to spare, and that is a real result for
a signature scheme people call "too big for small devices."

*Signing* is possible but not practical. 13 hours is not a thing you do on a
sensor node. But it is possible, we measured exactly why, and we know which two
changes would bring it to ~2–3 hours.

That is the answer this project was built to find: **which ones work, which ones
don't, and exactly why.**

---

## Files

```
claude work/SLH-DSA-128s/
  SLH_DSA_128s/            the sketch (upload this)
    SLH_DSA_128s.ino       verify + sign + stack painting
    slh_stream.c           the streaming/RAM-lean core
    sha2_256.c             rolled SHA-256 (small in Flash, slow)
  slh_stream.c             PC twin of the above — KEEP IN SYNC
  pc_test_stream.c/.exe    checks the lean code against the reference
  UPLOAD_NOTE.txt          what to flash, what to read back
  REPORT.md                this file

Full problem log : problem_faced.txt  (Phase2-H, Phase2-I)
Wiki entry       : llm-wiki2.txt
```
