# WP3 — Secure Checkpoint Protocol: Design

Goal (proposal.doc, WP3): design the actual checkpoint mechanism for
WP2's ~34-byte SAVE set (`m` + phase + loop position), satisfying
integrity, authenticity, freshness, anti-rollback, atomicity, and
confidentiality where required.

## 0. A correction to WP2's confidentiality assumption

WP2 classified `m` as "Category 1 SAVE" and treated `K` (the shared
secret) as the only value needing DISCARD-level confidentiality. That
needs one refinement before designing the checkpoint: **`K` is a public,
unkeyed function of `m` and the public key** — `K = G(m || H(pk))[0:32]`,
and `G` (SHA3-512) and `H(pk)` are both things anyone can compute. This
means **an attacker who reads a plaintext checkpoint containing `m` can
derive `K` themselves, with no other secret material at all.** Storing
`m` in the clear in a checkpoint is therefore cryptographically
equivalent to storing `K` in the clear — it defeats WP2's own DISCARD
rule by the back door. The checkpoint's confidentiality requirement for
`m` must be treated as being exactly as strict as `K`'s.

This project has no secure key storage on this hardware (see the
timing-leak track's NW-5 finding — the secret key already sits in plain,
unencrypted flash on a stock UNO). The honest, achievable goal is
therefore: **protect the checkpoint's confidentiality using the SAME
secret material already relied on for everything else (`sk`) — no
better, but no worse, than the existing hardware baseline.** Anyone who
can already read `sk` off this chip could forge or decrypt a checkpoint
too; that is a pre-existing, already-documented limit of this specific
$3 board, not a new hole this design introduces.

## 1. Threat model (from proposal.doc Section 20, adopted as-is)

The attacker can interrupt power, reset the device, read or tamper with
the non-volatile checkpoint storage, replay an older checkpoint, modify
checkpoint bytes, and repeatedly interrupt execution. Not assumed:
invasive silicon attacks, full secret extraction, or breaking the
underlying PQC algorithm.

## 2. Key derivation — reuses `z`, no new secret provisioned

Two keys, each a domain-separated SHA3-256 hash of an EXISTING on-chip
secret, computed on demand (never stored):

```
CK (confidentiality key) = SHA3-256( z || "CKPT-ENC-KEY" )   [32 B]
MK (integrity key)       = SHA3-256( z || "CKPT-MAC-KEY" )   [32 B]
```

**Derived from `z` (the 32-byte implicit-rejection seed), not from `sk`
(768 bytes) — deliberately, for two reasons:**

1. **Practical.** `sk` is 768 bytes of PROGMEM (flash); absorbing all of
   it into Keccak on this chip would need multiple 136-byte staging
   copies from flash to RAM (the way `gen_matrix_poly` already stages
   its 32-byte seed), adding real code complexity for no security
   benefit. `z` is exactly the size of one absorb block and is already
   staged into RAM by existing code paths — reusing that exact pattern
   (see Section 6) keeps this addition small.
2. **A small defense-in-depth improvement.** `z`'s disclosure alone only
   affects the implicit-rejection fallback path — it does not, by
   itself, let an attacker decrypt real ciphertexts the way `sk`'s
   disclosure would. Deriving the checkpoint keys from `z` instead of
   `sk` means checkpoint protection never "spends" any additional
   exposure of the more critical secret. (On this specific hardware,
   NW-5 already established both secrets are equally exposed via a
   flash dump — so this is marginal, not a hard guarantee — but it
   costs nothing to choose the less-critical secret when the choice is
   free, and it is the right habit for future hardware where the two
   secrets might not be equally exposed.)

Domain separation (the distinct trailing labels) ensures `CK != MK` even
though both derive from the same `z`, and that neither key collides with
any other SHA3 use already in the codebase (matrix generation, noise
sampling, the FO hash, or `z`'s own use in `rejection_key()`) because
none of those absorb this exact label.

## 3. Confidentiality: per-checkpoint keystream, not a fixed mask

Reusing `CK` as a *fixed* one-time-pad-style mask across many different
checkpoints (many different `m` values, over the device's operating
lifetime) would be a real two-time-pad weakness: an attacker capturing
two checkpoint snapshots could XOR them to recover `m1 XOR m2`. Instead,
the mask is derived fresh per checkpoint from `CK` and that checkpoint's
own sequence number:

```
mask       = SHA3-256( CK || seq )[0:32]
m_masked   = m XOR mask
```

Since `seq` is unique per checkpoint (Section 5), no two checkpoints
ever reuse the same mask, closing the two-time-pad issue at the cost of
one extra hash call (~22 µs-class cost per WP1's measurements for a
similarly-sized hash).

## 4. Integrity and authenticity: a keyed hash (safe here specifically because it's SHA3)

```
tag = SHA3-256( MK || seq || phase || loop || m_masked )[0:16]
```

This is a simple prefix-MAC (`H(key || message)`), not a full HMAC. That
construction is famously UNSAFE for SHA-2-family hashes (length-extension
attacks let an attacker append data and produce a valid tag without
knowing the key) — but it is considered safe for SHA-3/Keccak-based
hashes specifically, because Keccak's sponge construction does not have
the length-extension property that made HMAC necessary for SHA-2 in the
first place. Using the simpler prefix-MAC here is a deliberate, correct
simplification for this specific primitive, not a shortcut that
compromises security — and it reuses the existing `keccak_absorb_raw`/
`keccak_squeeze_raw` machinery with zero new code paths.

The tag is truncated to 16 bytes (128 bits) rather than the full 32 —
128-bit forgery resistance is far beyond what a physically-interruptible
$3 microcontroller needs to defend against in this threat model, and
halving the tag halves the EEPROM footprint.

## 5. Freshness / anti-rollback: monotonic sequence number, with an honest limit stated

Each checkpoint carries a 2-byte `seq` that increments on every save. On
load, of the (up to two) structurally-valid checkpoints found, the one
with the higher `seq` is trusted.

**What this defends against:** an attacker tricking the device into
loading an OLDER of its own two on-device checkpoint slots (e.g. by
corrupting only the current slot, hoping the device falls back to the
stale one) — the sequence number makes that fail closed, always
preferring the newer valid slot.

**What this does NOT defend against, stated honestly:** an attacker who
clones the ENTIRE EEPROM contents at one point in time and restores that
full clone later. Both checkpoint slots, and their sequence numbers and
MACs, would be entirely self-consistent and valid at the time they were
cloned — nothing stored *only on this same EEPROM* can detect that kind
of wholesale replay, because the device has no trusted state that lives
outside the very storage being attacked. This is a fundamental limit of
single-non-volatile-domain devices, already identified in the
proposal's own literature review (secure intermittent computing) as
needing something like an external monotonic counter or a trusted
online party to fully close — neither of which exists on a stock UNO.
**The achievable, honest goal here is detection-grade freshness against
partial/local tampering, not cryptographic prevention of a full-EEPROM
clone-and-restore attack** — matching this whole project's established
practice (see NW-5) of stating hardware ceilings plainly instead of
overclaiming.

## 6. Atomicity: A/B ping-pong slots

Two fixed EEPROM slots. A save always targets the slot that is currently
NOT the trusted one (i.e., the one with the lower — or invalid — `seq`),
leaving the currently-trusted slot completely untouched during the
write. If power is lost mid-write to the target slot, its `tag` (which
covers every other field in the record) will not verify against
whatever partial mix of old and new bytes ended up there, so the load
routine correctly discards it and falls back to the still-intact other
slot — the classic, well-understood A/B-slot atomic-commit pattern, and
the reason a torn write can never corrupt the state the device actually
trusts.

## 7. Record layout (52 bytes, EEPROM-resident)

```
offset  size  field
0       2     seq        (uint16, monotonic)
2       1     phase      (which encapsulation phase, E1..E18; 0 = idle/none)
3       1     loop       (packed: high nibble = i, low nibble = j)
4       32    m_masked   (m XOR per-checkpoint keystream)
36      16    tag        (truncated keyed SHA3-256, covers bytes 0..35)
                          total: 52 bytes
```

EEPROM layout on the UNO (1024 B total):

```
[0,    768)  ciphertext                (existing, unchanged)
[768,  820)  checkpoint slot A (52 B)
[820,  872)  checkpoint slot B (52 B)
[872, 1024)  unused (152 B spare)
```

## 8. Where checkpoints happen — reuses WP2's phase boundaries, zero extra RAM

Checkpointing is only meaningful at the phase boundaries WP1 already
enumerated (E1..E18), and only worth doing where a real amount of
recompute would otherwise be lost (e.g. after E9/E18, once a
row/column's ciphertext bytes are already safely in EEPROM — WP2's
Section 3.3 finding that ciphertext writes double as their own partial
checkpoint). At those specific boundaries, `g_a`/`g_b`/`g_c` (the 1,536 B
working set) are guaranteed dead — their live content has just been
flushed to EEPROM or is about to be freshly regenerated — so
`ckpt_save`/`ckpt_load`'s own key-derivation and masking scratch space
reuses `g_a` and `g_c` directly (as two separate 32B scratch regions —
one step needs two 32B values alive at once) plus `g_b`'s existing
`GB_KECCAK`/`GB_SQZBUF` areas, instead of allocating anything new. This
is the same "reuse the existing buffer, don't add RAM" discipline this
project's production code already follows everywhere else (see WP0's
`g_kem_tmp` reuse, and the timing-leak track's NW-6 lesson about
instrumentation code silently eating the chip's tiny stack margin) — and
it turned out to be load-bearing, not optional: see WP3_FINDINGS.md
Section 3 for the three measurement-and-redesign cycles it took to bring
the real, measured stack cost down from an unusable ~460B to a
deployable ~190B.

## 9. Correctness guarantee

`ckpt_load` returns "no valid checkpoint" unless a slot's tag verifies —
so a resumed encapsulation either gets back the EXACT `m`/phase/loop it
saved, or is told plainly that nothing trustworthy was found and it must
start over. It can never silently resume from wrong or corrupted data;
that failure mode was a design goal, not an accident of the MAC check.

## 10. What is deliberately NOT built in WP3

- No confidentiality/integrity protection for the ciphertext itself — it
  is the algorithm's own PUBLIC output already, per WP2 Section 3.3.
- No protection against the full-EEPROM-clone rollback attack — see
  Section 5's honest limit.
- No checkpointing of decapsulation — per WP2 Finding 1, it needs none.
- No adaptive decision about *when* to checkpoint — that is WP4's job;
  WP3 only builds the mechanism WP4 will decide when to invoke.
