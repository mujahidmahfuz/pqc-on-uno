// checkpoint_body.h — WP3: Secure Checkpoint Protocol for ML-KEM-512
// encapsulation. See WP3_DESIGN.md for the full design and rationale.
//
// MUST be #included AFTER k512_kem_body.h (needs g_a/g_b/g_c, GB_KECCAK,
// GB_SQZBUF, keccak_absorb_raw/keccak_squeeze_raw, SHA3_256_RATE, and
// avr/eeprom.h's eeprom_read_byte/eeprom_update_byte).
//
// RAM DISCIPLINE — REVISION 3 (final): revisions 1 and 2 measured (via
// avr-gcc -fstack-usage, this project's established recipe) at ~460B and
// then ~330-410B of worst-case call-chain depth -- both far more than
// this chip's spare stack. The fix: every 32-byte value this file
// handles (derived keys, the per-checkpoint keystream, the masked
// random-input payload) lives in one of TWO BSS scratch regions --
// CKPT_SCRATCH (g_a) and CKPT_SCRATCH2 (g_c) -- never in a stack local.
// This is safe specifically because WP3_DESIGN.md Section 8 already
// established g_a/g_b/g_c are guaranteed dead at every point a
// checkpoint save/load can happen (checkpointing only occurs BETWEEN
// encapsulation phases, never during one). The second scratch region
// exists because one specific step needs TWO 32-byte values alive
// simultaneously (the freshly-computed m_masked, stashed in
// CKPT_SCRATCH2, while CKPT_SCRATCH is reused to derive the MAC key) --
// using the SAME region for both would silently corrupt one with the
// other. Only small scalars (seq/phase/loop, loop counters, a 16B
// stored-tag buffer) remain on the stack. Measured result: see
// WP3_FINDINGS.md.
//
// This is the SAME lesson WP1 already produced once (a profiling tool
// eating 100% of spare stack) recurring for actual production code --
// and, unlike a profiling tool, this code cannot be thrown away
// afterward, so getting this right matters even more here.

#define CKPT_SLOT_A_BASE 768
#define CKPT_SLOT_B_BASE 820
#define CKPT_RECORD_SIZE 52
#define CKPT_TAG_LEN     16
#define CKPT_PHASE_NONE  0   // "no checkpoint present" sentinel

#define CKPT_SCRATCH  ((uint8_t *)g_a)   // primary 32B scratch
#define CKPT_SCRATCH2 ((uint8_t *)g_c)   // secondary 32B scratch (see header note)

// ---- key derivation: SHA3-256(z || label), result left in CKPT_SCRATCH. ----
static void ckpt_kdf_scratch(const uint8_t *z_pgm, const char *label) {
    uint8_t *in = GB_SQZBUF;
    uint8_t k, n;
    for (k = 0; k < 32; k++) in[k] = pgm_read_byte(z_pgm + k);
    n = 32;
    while (label[n - 32] != 0 && n < 32 + 16) { in[n] = (uint8_t)label[n - 32]; n++; }
    keccak_absorb_raw(GB_KECCAK, SHA3_256_RATE, in, n, 0x06);
    keccak_squeeze_raw(GB_SQZBUF, 1, GB_KECCAK, SHA3_256_RATE);
    memcpy(CKPT_SCRATCH, GB_SQZBUF, 32);
}

// ---- per-checkpoint keystream: SHA3-256(CKPT_SCRATCH(=CK) || seq)[0:32],
// result overwrites CKPT_SCRATCH (CK is dead once the keystream exists). ----
static void ckpt_mask_scratch(uint16_t seq) {
    uint8_t *in = GB_SQZBUF;
    memcpy(in, CKPT_SCRATCH, 32);
    in[32] = (uint8_t)(seq & 0xFF);
    in[33] = (uint8_t)(seq >> 8);
    keccak_absorb_raw(GB_KECCAK, SHA3_256_RATE, in, 34, 0x06);
    keccak_squeeze_raw(GB_SQZBUF, 1, GB_KECCAK, SHA3_256_RATE);
    memcpy(CKPT_SCRATCH, GB_SQZBUF, 32);
}

// ---- raw EEPROM record I/O ----
static void ckpt_read_header(int base, uint16_t *seq, uint8_t *phase, uint8_t *loop) {
    uint8_t lo = eeprom_read_byte((uint8_t *)(uintptr_t)(base + 0));
    uint8_t hi = eeprom_read_byte((uint8_t *)(uintptr_t)(base + 1));
    *seq = (uint16_t)lo | ((uint16_t)hi << 8);
    *phase = eeprom_read_byte((uint8_t *)(uintptr_t)(base + 2));
    *loop = eeprom_read_byte((uint8_t *)(uintptr_t)(base + 3));
}
static void ckpt_read_tag(int base, uint8_t tag[16]) {
    for (int i = 0; i < 16; i++) tag[i] = eeprom_read_byte((uint8_t *)(uintptr_t)(base + 36 + i));
}

// Checks ONE slot's structural validity. Streams the stored m_masked
// bytes directly from EEPROM into the tag-verification message buffer
// (GB_SQZBUF) -- never materializes them as a 32B stack local at all.
static uint8_t ckpt_slot_check(const uint8_t *z_pgm, int base,
                               uint16_t *seq_out, uint8_t *phase_out, uint8_t *loop_out) {
    ckpt_read_header(base, seq_out, phase_out, loop_out);
    if (*phase_out == CKPT_PHASE_NONE) return 0;

    uint8_t stored_tag[16];
    ckpt_read_tag(base, stored_tag);

    ckpt_kdf_scratch(z_pgm, "CKPT-MAC-KEY");   // CKPT_SCRATCH = MK

    uint8_t *in = GB_SQZBUF;
    memcpy(in, CKPT_SCRATCH, 32);
    in[32] = (uint8_t)(*seq_out & 0xFF);
    in[33] = (uint8_t)(*seq_out >> 8);
    in[34] = *phase_out;
    in[35] = *loop_out;
    for (int i = 0; i < 32; i++) in[36 + i] = eeprom_read_byte((uint8_t *)(uintptr_t)(base + 4 + i));
    keccak_absorb_raw(GB_KECCAK, SHA3_256_RATE, in, 68, 0x06);
    keccak_squeeze_raw(GB_SQZBUF, 1, GB_KECCAK, SHA3_256_RATE);

    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= GB_SQZBUF[i] ^ stored_tag[i];
    return diff == 0;
}

// ============================================================
// PUBLIC API
// ============================================================

// Save a checkpoint. Targets whichever slot is NOT currently trusted
// (A/B ping-pong -- see WP3_DESIGN.md Section 6 for atomicity). phase
// must be nonzero (CKPT_PHASE_NONE is reserved to mean "empty slot").
void ckpt_save(const uint8_t *z_pgm, uint8_t phase, uint8_t loop, const uint8_t m[32]) {
    uint16_t seqA, seqB; uint8_t phA, loA, phB, loB;
    uint8_t validA = ckpt_slot_check(z_pgm, CKPT_SLOT_A_BASE, &seqA, &phA, &loA);
    uint8_t validB = ckpt_slot_check(z_pgm, CKPT_SLOT_B_BASE, &seqB, &phB, &loB);
    (void)phA; (void)loA; (void)phB; (void)loB;

    int trusted = -1;
    if (validA && validB) trusted = (seqA >= seqB) ? 0 : 1;
    else if (validA) trusted = 0;
    else if (validB) trusted = 1;

    int target_base = (trusted == 0) ? CKPT_SLOT_B_BASE : CKPT_SLOT_A_BASE;
    uint16_t new_seq = (uint16_t)((trusted == 0 ? seqA : (trusted == 1 ? seqB : 0)) + 1);

    // m_masked into CKPT_SCRATCH.
    ckpt_kdf_scratch(z_pgm, "CKPT-ENC-KEY");            // scratch = CK
    ckpt_mask_scratch(new_seq);                          // scratch = keystream
    for (int i = 0; i < 32; i++) CKPT_SCRATCH[i] ^= m[i]; // scratch = m_masked

    memcpy(CKPT_SCRATCH2, CKPT_SCRATCH, 32);   // stash m_masked before deriving MK clobbers scratch

    ckpt_kdf_scratch(z_pgm, "CKPT-MAC-KEY");    // scratch = MK; scratch2 still holds m_masked

    uint8_t *in = GB_SQZBUF;
    memcpy(in, CKPT_SCRATCH, 32);
    in[32] = (uint8_t)(new_seq & 0xFF);
    in[33] = (uint8_t)(new_seq >> 8);
    in[34] = phase;
    in[35] = loop;
    memcpy(in + 36, CKPT_SCRATCH2, 32);
    keccak_absorb_raw(GB_KECCAK, SHA3_256_RATE, in, 68, 0x06);
    keccak_squeeze_raw(GB_SQZBUF, 1, GB_KECCAK, SHA3_256_RATE);   // tag now at GB_SQZBUF[0..15]

    int p = target_base;
    eeprom_update_byte((uint8_t *)(uintptr_t)(p++), (uint8_t)(new_seq & 0xFF));
    eeprom_update_byte((uint8_t *)(uintptr_t)(p++), (uint8_t)(new_seq >> 8));
    eeprom_update_byte((uint8_t *)(uintptr_t)(p++), phase);
    eeprom_update_byte((uint8_t *)(uintptr_t)(p++), loop);
    for (int i = 0; i < 32; i++) eeprom_update_byte((uint8_t *)(uintptr_t)(p++), CKPT_SCRATCH2[i]);
    for (int i = 0; i < 16; i++) eeprom_update_byte((uint8_t *)(uintptr_t)(p++), GB_SQZBUF[i]);
}

// Load the newest structurally-valid checkpoint. Returns 1 and fills the
// outputs if one was found; returns 0 (outputs untouched) otherwise --
// caller must treat 0 as "start a fresh operation," never as "resume
// from zeroed state."
uint8_t ckpt_load(const uint8_t *z_pgm, uint16_t *seq_out, uint8_t *phase_out,
                  uint8_t *loop_out, uint8_t m_out[32]) {
    uint16_t seqA, seqB; uint8_t phA, loA, phB, loB;
    uint8_t validA = ckpt_slot_check(z_pgm, CKPT_SLOT_A_BASE, &seqA, &phA, &loA);
    uint8_t validB = ckpt_slot_check(z_pgm, CKPT_SLOT_B_BASE, &seqB, &phB, &loB);

    int winner = -1;
    if (validA && validB) winner = (seqA >= seqB) ? 0 : 1;
    else if (validA) winner = 0;
    else if (validB) winner = 1;
    if (winner < 0) return 0;

    int base = (winner == 0) ? CKPT_SLOT_A_BASE : CKPT_SLOT_B_BASE;
    uint16_t seq = (winner == 0) ? seqA : seqB;
    *phase_out = (winner == 0) ? phA : phB;
    *loop_out  = (winner == 0) ? loA : loB;
    *seq_out = seq;

    ckpt_kdf_scratch(z_pgm, "CKPT-ENC-KEY");   // scratch = CK
    ckpt_mask_scratch(seq);                     // scratch = keystream

    for (int i = 0; i < 32; i++)
        m_out[i] = eeprom_read_byte((uint8_t *)(uintptr_t)(base + 4 + i)) ^ CKPT_SCRATCH[i];
    return 1;
}

// Mark both slots empty. Call once an operation completes normally, so a
// stale checkpoint never lingers to be mistaken for something to resume.
void ckpt_clear(void) {
    eeprom_update_byte((uint8_t *)(uintptr_t)(CKPT_SLOT_A_BASE + 2), CKPT_PHASE_NONE);
    eeprom_update_byte((uint8_t *)(uintptr_t)(CKPT_SLOT_B_BASE + 2), CKPT_PHASE_NONE);
}
