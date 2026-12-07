# Future Improvements — PQC on Arduino

**What we have now:** Full CCA-secure Kyber-512 KEM running on Arduino UNO R3 (2KB RAM).
**What this file covers:** Every next step, explained simply, with depth.

---

## THE BIG PICTURE — Where We Are vs Where We Want To Be

```
CURRENT STATE (Method 5):
┌─────────────────────────────────────────────────────────────┐
│  Arduino UNO                                                │
│  ├── KEM enc ✓ (934ms)                                      │
│  ├── KEM dec ✓ (92ms)                                       │
│  ├── CCA-secure (FO transform) ✓                            │
│  ├── Keygen ✗ (done on PC, burned to flash)                 │
│  ├── Real RNG ✗ (using fixed test bytes)                    │
│  └── Real communication ✗ (enc and dec on same device)      │
└─────────────────────────────────────────────────────────────┘

GOAL STATE (fully self-contained, real-world ready):
┌─────────────────────────────────────────────────────────────┐
│  Arduino A (sensor)      Arduino B (server)                 │
│  ├── Generates own keypair (on-chip)                        │
│  ├── Sends pk over wire ──────────────►                     │
│  │                        ├── KEM enc (generates ct + K)    │
│  │                        └── Sends ct back ◄───────────    │
│  ├── KEM dec → same K                                       │
│  └── Both print matching shared secret                      │
│                                                             │
│  Powered by: hardware RNG + real UART communication         │
│  Result: quantum-safe encrypted channel, no PC involved     │
└─────────────────────────────────────────────────────────────┘
```

---

## IMPROVEMENT 1 — On-Chip Keygen (The Most Important Gap)

### What Is Keygen?

Key generation is the process of creating a brand new keypair from scratch.
- **Public key (pk):** 800 bytes. Share with everyone.
- **Secret key (sk):** 768 bytes. Keep private forever.

Right now, we generate the keypair on a PC using a tool called `keygen_tool.c`,
then manually copy the bytes into the Arduino's flash memory.

This is like a factory that ships every lock in the world with the same key.
You want each device to generate its OWN unique key on first boot — so even if
one device is hacked, other devices stay safe.

### Why We Can't Do It on UNO Right Now

Keygen needs to build a temporary matrix during computation.

```
Inside indcpa_keypair():
  polyvec a[2]:   2048 bytes  ← the matrix A (2 polynomial vectors)
  polyvec e:      1024 bytes  ← error polynomial
  polyvec pkpv:   1024 bytes  ← public key polynomial
  polyvec skpv:   1024 bytes  ← secret key polynomial
  buf[64]:          64 bytes
  TOTAL STACK:    6184 bytes

Arduino UNO free stack: ~254 bytes
Shortfall: 5930 bytes over limit
```

The matrix A alone is 2,048 bytes. The Arduino only has ~254 bytes of free stack.
There is no way to make this fit on the UNO as-is.

### Solution A — Streaming Keygen (Hard, Novel, Worth Trying)

Same idea as our streaming enc: compute one piece at a time.

**The math of keygen:**
```
1. Generate seed → expand to public seed + noise seed
2. Generate matrix A from public seed (K×K polynomials)
3. Generate secret sk (small polynomial)
4. Generate error e (small polynomial)
5. pk = A × sk + e
```

**Streaming idea:**
```
Instead of loading all of A at once (2048B):
  - Compute pk[0] = A[0][0]×sk[0] + A[0][1]×sk[1] + e[0]
  - Compute pk[1] = A[1][0]×sk[0] + A[1][1]×sk[1] + e[1]

Process one row at a time, store sk in PROGMEM-equivalent space.
Peak RAM: 3 polynomials × 512B = 1536B (same as enc/dec!)
```

**Challenges:**
- sk cannot be in PROGMEM during keygen (we're writing it, not just reading)
- After keygen, sk must be saved somewhere permanent (EEPROM? Only 1KB and sk is 768B)
- EEPROM write endurance: ~100,000 writes per byte — acceptable for keygen

**Where to implement:** Arduino Mega (8KB RAM) first to validate the math,
then optimize back down to UNO if possible.

**Files to create:**
```
claude work/method6_onchip_keygen/
  k512_keygen.h     — keygen API
  k512_keygen.c     — streaming keygen implementation
  method6_keygen.ino — test: generate keypair, enc, dec on same device
```

### Solution B — Use a Bigger Arduino (Easier, Less Interesting)

| Board | RAM | Can Do Keygen? | Notes |
|-------|-----|----------------|-------|
| Arduino Mega | 8KB | Maybe (need 6KB stack) | Same AVR, 8-bit |
| Arduino Due | 96KB | Yes, easily | ARM Cortex-M3, 32-bit, 84MHz |
| Arduino Nano 33 BLE | 256KB | Trivially | ARM Cortex-M4, has BLE |
| ESP32 | 520KB | Trivially | WiFi+BT built-in |
| Raspberry Pi Pico | 264KB | Easily | ARM Cortex-M0+, very cheap |

**Recommendation:** Start with **Arduino Due** (96KB RAM).
- Still embedded (no OS, limited resources)
- 32-bit ARM means SHA3/Keccak runs ~4× faster (no 64-bit emulation penalty)
- 84MHz vs 16MHz = 5× faster clock
- Proves PQC is practical for the "mid-range" embedded world

**Expected Due performance:**
```
Keygen:  ~50ms    (vs impossible on UNO)
Enc:     ~80ms    (vs 934ms on UNO)
Dec:     ~15ms    (vs 92ms on UNO)
Total:   ~145ms   (vs ~1027ms on UNO)
```

### What Keygen Gives Us

Once keygen works on-chip:
```
Current flow:                     With on-chip keygen:
1. PC generates keypair           1. Arduino powers on
2. PC compiles keypair into       2. Arduino generates its OWN keypair
   Arduino firmware               3. Arduino stores sk in EEPROM
3. Arduino flashed with keys      4. Arduino broadcasts pk
4. Arduino can enc/dec            5. Arduino can enc/dec

Difference: Device is NOW fully   Difference: Device is TRULY
self-contained from setup.        self-contained from birth.
```

---

## IMPROVEMENT 2 — Real Hardware RNG (Essential for Security)

### What Is RNG and Why Does It Matter?

RNG = Random Number Generator. Kyber needs truly random bytes to:
- Generate secret keys during keygen
- Generate the KEM seed m during encapsulation

**The problem with fake randomness:**
```
Bad RNG: m = {0x01, 0x02, 0x03, ...}  ← NEVER do this in production
         (same m every time = same K every time = attacker knows K)

Good RNG: m = {0xA3, 0x7F, 0x2C, ...}  ← different every single time
          (unpredictable even if attacker watches the device)
```

If an attacker can guess your random seed, they can:
1. Predict your keypair → know your private key
2. Predict your KEM seed → know the shared secret K
3. Decrypt everything you've ever encrypted

**Current state:** We use `test_coins = {0x01, 0x02, 0x03, ...}` — fixed bytes.
Fine for demonstrating the algorithm works. Fatal for real security.

### Option A — ATECC608A Chip (Best for Production)

The ATECC608A is a tiny security chip made by Microchip Technology.
Think of it as a tiny safe that generates truly random numbers and stores secrets.

```
┌──────────────────────────────────────────────────────┐
│  ATECC608A                                           │
│  ├── True Random Number Generator (TRNG)            │
│  ├── Secure key storage (keys never leave the chip) │
│  ├── SHA-256 hardware acceleration                  │
│  ├── I2C interface (only 2 wires to Arduino)        │
│  └── Price: ~$1 per chip                            │
└──────────────────────────────────────────────────────┘
```

**How to connect to Arduino:**
```
ATECC608A → Arduino UNO
  SDA  →  A4 (I2C data)
  SCL  →  A5 (I2C clock)
  VCC  →  3.3V
  GND  →  GND
```

**How to use in code:**
```c
// Instead of fixed test bytes:
uint8_t m[32];
ATECC608A_random(m, 32);  // fills m with 32 truly random bytes
k512_kem_enc(pk_pgm, H_pk_pgm, m, K_out);
```

**What makes ATECC608A special:**
- The random numbers come from thermal noise in the silicon — physically unpredictable
- Even the chip manufacturer cannot predict the output
- The chip also stores secrets (like sk) and never lets them leave in plaintext

### Option B — ADC Noise Sampling (Free, Weaker)

Every Arduino has analog input pins. When you read an unconnected pin, you get
random-ish noise from:
- Electromagnetic interference in the environment
- Thermal noise in the resistors
- Capacitive coupling between traces

```c
// Harvest entropy from analog noise
uint8_t get_random_byte(void) {
    uint8_t result = 0;
    for (int bit = 0; bit < 8; bit++) {
        // Read the least-significant bit of ADC noise
        result = (result << 1) | (analogRead(A0) & 1);
        delayMicroseconds(100); // let noise settle
    }
    return result;
}

// Get 32 random bytes
void randombytes_adc(uint8_t *out, int len) {
    for (int i = 0; i < len; i++)
        out[i] = get_random_byte();
}
```

**Problems with ADC noise:**
- Only ~2-4 bits of real entropy per 10-bit reading (the rest is predictable)
- Attacker who knows the circuit can predict it
- Acceptable for demonstrations, NOT for production security

**Better ADC approach — Von Neumann extractor:**
```c
// Takes pairs of bits, only keeps non-equal pairs
// 00 → skip, 11 → skip, 01 → output 0, 10 → output 1
// This removes bias from the noise source
```

### Option C — Ring Oscillator (Software, No Extra Hardware)

A ring oscillator creates entropy from timing jitter between two software loops
running at slightly different speeds (affected by voltage, temperature, chip variation).

**Concept:**
```c
// Two loops counting at slightly different rates
// The difference is unpredictable
uint8_t ring_osc_bit(void) {
    volatile uint16_t counter1 = 0, counter2 = 0;
    // Loop 1: count up to 1000
    while (counter1 < 1000) counter1++;
    // Loop 2: count based on loop 1's timing
    // The exact value of counter2 depends on interrupt timing
    return counter2 & 1; // least significant bit = random
}
```

**Recommendation for this project:**
```
Demo/research:  ADC noise (already on the board, free)
Production:     ATECC608A (~$1, proper TRNG, I2C)
```

---

## IMPROVEMENT 3 — Two-Device Real Communication

### What This Proves

Right now, the enc and dec happen on the SAME Arduino. That is a valid functional test
but not a real key exchange. A real key exchange has TWO parties who have NEVER shared
a secret before, communicating over a channel that an eavesdropper might be watching.

```
CURRENT TEST:
┌──────────────────────────────┐
│ Single Arduino               │
│ ├── enc(pk, m) → EEPROM      │  ← same device does both
│ └── dec(sk) ← EEPROM         │
└──────────────────────────────┘

REAL PROTOCOL:
┌────────────────┐    wire/radio    ┌────────────────┐
│ Arduino A      │◄────────────────►│ Arduino B      │
│ (IoT sensor)   │                  │ (gateway/server)│
│                │                  │                 │
│ Has: sk, pk    │── sends pk ─────►│                 │
│                │                  │ Runs KEM enc    │
│                │◄── sends ct ─────│ Has: K (secret) │
│ Runs KEM dec   │                  │                 │
│ Has: K (secret)│                  │                 │
└────────────────┘                  └────────────────┘
Both now share K — quantum-safe, never transmitted K itself!
```

### UART Communication (Simplest)

UART = Universal Asynchronous Receiver Transmitter. It is the simplest way to
send bytes between two Arduinos. Uses 2 wires: TX (transmit) and RX (receive).

```
Arduino A              Arduino B
  TX ──────────────────► RX
  RX ◄────────────────── TX
  GND ─────────────────── GND   (must share ground!)
```

**Protocol design:**

```
Step 1: Arduino A sends pk (800 bytes) to Arduino B
        A sends: [0xAA][0x03][0x20] + pk[0..799]
        (0xAA = start byte, 0x0320 = 800 in big-endian)

Step 2: Arduino B receives pk, runs kem_enc
        B generates m (random bytes)
        B runs k512_kem_enc(pk, H(pk), m, K)
        B has: K[32] (shared secret), ct in EEPROM

Step 3: Arduino B sends ct (768 bytes) to Arduino A
        B sends: [0xBB][0x03][0x00] + ct[0..767]

Step 4: Arduino A receives ct, stores in EEPROM, runs kem_dec
        A runs k512_kem_dec(sk, pk, H(pk), z, K)
        A has: K[32]

Step 5: Both print K to Serial — they should match!
```

**Baud rate consideration:**
At 9600 baud (bits per second): 800 bytes takes ~0.83 seconds to transmit.
At 115200 baud: 800 bytes takes ~0.07 seconds. Use 115200 for speed.

**Files to create:**
```
claude work/method7_two_device/
  k512_protocol.h   — protocol byte definitions, packet format
  k512_protocol.c   — send/receive functions
  method7_device_a.ino — Alice's sketch (has keypair, does dec)
  method7_device_b.ino — Bob's sketch (receives pk, does enc, sends ct)
```

### SPI Communication (Faster)

SPI = Serial Peripheral Interface. Uses 4 wires, much faster than UART.
Can run at 1-4 MHz, transferring 800 bytes in under 1 millisecond.

```
Master (Arduino B)     Slave (Arduino A)
  SCK  ──────────────► SCK  (clock)
  MOSI ──────────────► MOSI (data: master → slave)
  MISO ◄────────────── MISO (data: slave → master)
  SS   ──────────────► SS   (select: which slave to talk to)
  GND  ──────────────  GND
```

### I2C Communication (Simplest Wiring)

I2C uses only 2 wires and can have multiple devices on the same bus.
Good for connecting to RNG chips (like ATECC608A) at the same time.

### Radio Communication (Most Impressive Demo)

Using an NRF24L01 radio module (~$2), two Arduinos can communicate wirelessly.
Range: ~100 meters outdoors.

```
Arduino A (transmitter)    ~~~radio waves~~~    Arduino B (receiver)
  sends pk                                       receives pk
  receives ct ◄                                ► sends ct
  K = same!                                      K = same!
```

This is the most impressive demonstration:
**Two Arduino boards, no physical connection, establish a quantum-safe shared secret
over the air, visible to anyone but unbreakable by quantum computers.**

---

## IMPROVEMENT 4 — Port to ARM (Arduino Due / Raspberry Pi Pico)

### Why ARM Is Better for Kyber

The Arduino UNO uses an AVR (8-bit) processor. Keccak (SHA3) uses 64-bit math.
On AVR, every 64-bit operation takes 8 instructions (simulated in 8-bit chunks).
On ARM (32-bit), it takes 2 instructions. On a 64-bit computer, it takes 1.

```
Performance comparison for one Keccak-f[1600] permutation:

AVR (16MHz, 8-bit):   ~200,000 clock cycles  → ~12.5ms
ARM (84MHz, 32-bit):  ~15,000 clock cycles   → ~0.18ms
x86 (3GHz, 64-bit):   ~800 clock cycles      → ~0.00027ms
```

**For Kyber enc on Arduino Due vs UNO:**
```
UNO:  911ms (mostly EEPROM writes + keccak overhead)
Due:  ~80ms (ARM 32-bit keccak + faster clock + maybe use faster memory)
```

### Arduino Due

```
Specs:
  CPU:   ARM Cortex-M3 at 84MHz  (vs 16MHz AVR on UNO)
  RAM:   96KB (vs 2KB on UNO)
  Flash: 512KB (vs 32KB on UNO)
  EEPROM: None natively (use external or SD card)
  Price: ~$15-$40

What becomes possible with 96KB RAM:
  ✓ On-chip keygen (needs ~6KB stack — trivial with 96KB)
  ✓ Store pk and sk in RAM (no PROGMEM tricks needed)
  ✓ Store ct in RAM (no EEPROM needed)
  ✓ Full unmodified Kyber reference code with minor tweaks
  ✓ Multiple parallel sessions (enough RAM for several keypairs)
```

**Key differences in the code for Due:**
```c
// UNO: must use PROGMEM for everything
const uint8_t pk_pgm[800] PROGMEM = { ... };
uint8_t byte = pgm_read_byte(pk_pgm + i);

// Due: just use regular arrays (plenty of RAM)
uint8_t pk[800] = { ... };
uint8_t byte = pk[i];  // no special functions needed
```

**NTT speed improvement on Due:**
The zeta table (256 bytes) can sit in RAM on the Due.
Each NTT access goes from 4 cycles (PROGMEM on UNO) to 1 cycle (RAM on Due).
Roughly 4× faster NTT.

### Raspberry Pi Pico

```
Specs:
  CPU:   ARM Cortex-M0+ dual core at 133MHz
  RAM:   264KB
  Flash: 2MB (onboard)
  Price: ~$4 (cheapest capable board)
  
Advantage: Has a hardware True RNG built in!
           (No need for ATECC608A external chip)
           
import machine
rng = machine.rng()  # hardware RNG, done!
```

The Pico also supports MicroPython, which means you could potentially run Kyber
in Python first (for quick prototyping) and then port the optimized C version.

### Comparison Table — All Boards

```
Board           RAM      Clock   Keygen?  Kyber enc  Cost   Best for
─────────────────────────────────────────────────────────────────────
Arduino UNO     2KB      16MHz   No       934ms      $5     Proof it fits
Arduino Mega    8KB      16MHz   Maybe    ~900ms     $10    Streaming keygen test
Arduino Due     96KB     84MHz   Yes      ~80ms      $15    Full self-contained
RPi Pico        264KB    133MHz  Yes      ~30ms      $4     Best value
ESP32           520KB    240MHz  Yes      ~15ms      $5     WiFi demos
RPi 4           4GB      1.8GHz  Yes      <1ms       $35    Not embedded anymore
```

---

## IMPROVEMENT 5 — Benchmark vs Classical Cryptography

### What Is a Benchmark?

A benchmark is a side-by-side speed and size comparison. We want to show:
"Here is how PQC compares to the encryption you use today."

This is important because the professor (or anyone) might ask:
**"Is PQC slower? By how much? Is it worth it?"**

### Classical Cryptography on Arduino

Current standard for key exchange: **ECDH (Elliptic Curve Diffie-Hellman)**.
Used in TLS (your browser's HTTPS), SSH, Signal messenger, etc.

The most common curve: **Curve25519** (also called X25519).

```
ECDH (Curve25519) on Arduino UNO:
  Key generation: ~1-2 seconds
  Key exchange:   ~1-2 seconds
  Key size:       32 bytes (public + private)
  Security:       128 classical bits (but 0 quantum bits — broken by Shor's)

Kyber-512 on Arduino UNO (our result):
  Key generation: impossible on UNO (need PC)
  Enc + Dec:      ~1 second
  Key size:       pk=800B, sk=768B, ct=768B
  Security:       128 quantum bits (safe against quantum computers)
```

### What to Measure

```
Metric              ECDH (classical)    Kyber-512 (PQC)
────────────────────────────────────────────────────────
Enc time            ~1000ms             934ms
Dec time            ~1000ms             92ms
Public key size     32 bytes            800 bytes
Secret key size     32 bytes            768 bytes
Ciphertext size     32 bytes            768 bytes
Quantum-safe?       NO                  YES
RAM needed          ~500B               1794B
Flash needed        ~8KB                ~8KB
```

**The key message for the professor:**
Kyber-512 is roughly the same speed as ECDH on an Arduino, but uses more memory
for keys/ciphertext. The tradeoff: quantum resistance. As quantum computers advance,
ECDH will be broken. Kyber won't be.

### How to Do This Benchmark

```c
// In a benchmark sketch:
unsigned long t0, t1;

// Benchmark ECDH (using a library like uECC)
t0 = millis();
uECC_make_key(public_key, private_key, curve);
t1 = millis();
Serial.print("ECDH keygen: "); Serial.print(t1-t0); Serial.println("ms");

// Benchmark Kyber-512 enc
t0 = millis();
k512_kem_enc(pk_pgm, H_pk_pgm, m, K_out);
t1 = millis();
Serial.print("Kyber enc:   "); Serial.print(t1-t0); Serial.println("ms");
```

---

## PRIORITY ROADMAP — What To Do First

```
NOW (Method 5 complete):
  ✓ Full Kyber-512 KEM on UNO
  ✓ CCA-secure (FO transform)
  ✓ enc + dec streaming
  ✓ All tests pass

NEXT STEPS (in order of impact):

Step 1 ── HARDWARE RNG ────────────────────────────── (1-2 days)
│   Get ATECC608A chip (~$3 on Amazon/Aliexpress)
│   Wire to Arduino I2C pins
│   Replace test_coins with real random bytes
│   Result: Method 5 is now PRODUCTION-SAFE for randomness
│
Step 2 ── TWO-DEVICE DEMO ─────────────────────────── (3-5 days)
│   Get second Arduino UNO
│   Connect via UART (TX→RX, RX→TX, GND→GND)
│   Write method7_device_a.ino and method7_device_b.ino
│   Result: REAL quantum-safe key exchange between two devices
│
Step 3 ── ARDUINO DUE PORT ────────────────────────── (2-3 days)
│   Get Arduino Due
│   Port method5 code (remove PROGMEM, use RAM directly)
│   Add streaming keygen
│   Result: Fully self-contained — device generates its own keys
│
Step 4 ── STREAMING KEYGEN ON MEGA ────────────────── (1-2 weeks)
│   Get Arduino Mega
│   Design streaming keygen (hardest part)
│   Store sk in EEPROM after generation
│   Result: Proves keygen is possible even on 8KB devices
│
Step 5 ── BENCHMARK vs ECDH ───────────────────────── (2-3 days)
    Compare timing and size vs Curve25519
    Create comparison table
    Result: Clear demonstration of PQC tradeoffs
```

---

## WHAT EACH IMPROVEMENT PROVES

```
Improvement 1 (On-chip keygen):
  "A device can be born quantum-safe from scratch, no PC needed."

Improvement 2 (Real RNG):
  "The keys are truly random — not predictable by an attacker."

Improvement 3 (Two-device communication):
  "Two devices that have never met can agree on a shared secret
   quantum-safely over a wire or radio."

Improvement 4 (ARM port):
  "PQC is practical for the entire embedded ecosystem, not just
   the smallest possible device."

Improvement 5 (Benchmark):
  "PQC is competitively fast. The security upgrade is worth the
   small overhead in keys and memory."

ALL COMBINED:
  "Post-quantum cryptography is not just a future technology.
   It can be deployed TODAY on devices that are already in the field."
```

---

## SIMPLE SUMMARY (For Non-Technical Readers)

**What we built so far:**
A tiny Arduino (like what powers a toy robot) can now scramble and unscramble
messages using an algorithm that quantum computers cannot crack. We proved this works.

**What is still missing:**

1. **Self-made keys:** Right now we put the "lock" in the device during manufacturing.
   The improvement: the device makes its own lock and key the first time it turns on.

2. **Real randomness:** Right now we use a predictable test number. The improvement:
   a tiny chip that generates truly unpredictable numbers from physical noise.

3. **Two devices talking:** Right now one device encrypts AND decrypts (just testing).
   The improvement: two separate devices — one encrypts, one decrypts — over a wire.

4. **Faster devices:** The Arduino UNO is very slow (it takes ~1 second). Using a
   slightly bigger chip (Raspberry Pi Pico, ~$4) brings this down to ~30ms.

5. **Comparison:** Show side-by-side how our quantum-safe system compares in speed
   to the current (quantum-vulnerable) encryption everyone uses today.

---

*File created 2026-06-25 | Portable PQC Container Project*
*Current milestone: Method 5 (Full CCA-secure Kyber-512 KEM on Arduino UNO R3)*
