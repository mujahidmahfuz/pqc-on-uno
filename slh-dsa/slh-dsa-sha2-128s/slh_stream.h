/* slh_stream.h — streaming SLH-DSA for tiny RAM (Arduino UNO).
 * Sign never stores the whole signature; verify pulls it in small chunks.
 * Both buffer at most ONE FORS tree (208B) or ONE HT layer (704B) at a time. */
#ifndef _SLH_STREAM_H_
#define _SLH_STREAM_H_
#include <stddef.h>
#include <stdint.h>
#include "slh_dsa.h"

/* A sink receives the signature bytes in order as they are produced. */
typedef void (*slh_sink_fn)(void *ctx, const uint8_t *buf, size_t n);

/* A source copies n signature bytes at absolute offset off into buf.
 * On a PC: memcpy. On AVR: memcpy_P from a PROGMEM signature. */
typedef void (*slh_src_fn)(void *ctx, size_t off, uint8_t *buf, size_t n);

/* Stream-sign message m; every signature byte is passed to sink in order.
 * Returns total signature length produced (== slh_sig_sz(prm)). Deterministic. */
size_t slh_stream_sign(const uint8_t *sk, const uint8_t *m, size_t m_sz,
                       slh_sink_fn sink, void *sink_ctx, const slh_param_t *prm);

/* Stream-verify: pulls the signature via src (chunked). Returns 1 ok, 0 fail. */
int slh_stream_verify(const uint8_t *pk, const uint8_t *m, size_t m_sz,
                      slh_src_fn src, void *src_ctx, const slh_param_t *prm);

/* RAM-LEAN variants for the Arduino UNO: incremental WOTS-pk hashing (no 560B
 * buffer); sign also avoids the 704B layer buffer (re-derives roots, ~2x time).
 * Same results as the plain variants above; these are what the .ino calls. */
size_t slh_stream_sign_lo(const uint8_t *sk, const uint8_t *m, size_t m_sz,
                          slh_sink_fn sink, void *sink_ctx, const slh_param_t *prm);
int slh_stream_verify_lo(const uint8_t *pk, const uint8_t *m, size_t m_sz,
                         slh_src_fn src, void *src_ctx, const slh_param_t *prm);

#endif
