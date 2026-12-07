/* slh_stream.c — streaming SLH-DSA (sign+verify) for tiny RAM.
 *
 * Implemented by textually including the slhdsa-c reference so all of its
 * static helpers (fors_node, xmss_sign, xmss_pk_from_sig, base_2b, get_len,
 * split_digest, adrs_*) are visible here. We then add sign/verify variants
 * that emit/consume the signature in small pieces instead of a 7856B buffer.
 *
 * Correctness is anchored to the reference: on a PC these produce byte-identical
 * results (same signature digest, verify==1) as slh_sign_internal/verify_internal.
 */
#include "slh_dsa_body.h"          /* pulls in every static helper + the public API */
#include "slh_stream.h"

#ifdef SLH_MIN_BUILD
/* split_digest lives in the reference's public-API block, which is stripped on
 * the device (SLH_MIN_BUILD). It's tiny and needed by the lean paths, so keep a
 * copy here. Identical to the reference. */
static void split_digest(uint64_t *i_tree, uint32_t *i_leaf,
                         const uint8_t *digest, const slh_param_t *prm)
{
  size_t md_sz = (prm->k * prm->a + 7) / 8;
  const uint8_t *pi_tree = digest + md_sz;
  size_t i_tree_sz = (prm->h - prm->hp + 7) / 8;
  size_t i_leaf_sz = (prm->hp + 7) / 8;
  const uint8_t *pi_leaf = pi_tree + i_tree_sz;

  *i_tree = slh_toint(pi_tree, i_tree_sz);
  *i_leaf = slh_toint(pi_leaf, i_leaf_sz);
  if ((prm->h - prm->hp) != 64)
    *i_tree &= (UINT64_C(1) << (prm->h - prm->hp)) - UINT64_C(1);
  *i_leaf &= (1 << prm->hp) - 1;
}
#endif

/* ---------------- streaming SIGN ---------------- */

/* Fused FORS: for each of k trees, generate its (1+a)*n-byte sig into a small
 * buffer, hand it to the sink, and fold its root straight into the pk_fors
 * hash. Then pk_fors.
 *
 * noinline is load-bearing: this frame holds a few hundred bytes of buffers,
 * and if it is inlined into slh_stream_sign_lo they stay live through the
 * hypertree phase that follows, which overflows the UNO's 2KB. Kept separate,
 * they are gone before the hypertree starts. */
static void __attribute__((noinline))
fors_stream(slh_var_t *var, uint8_t *pk_fors, const uint8_t *md,
                        slh_sink_fn sink, void *sctx)
{
  const slh_param_t *prm = var->prm;
  size_t n = prm->n;
  uint32_t a = prm->a, k = prm->k, i, j, s, idx;
  uint32_t vi[SLH_MAX_K];
  uint8_t  node[SLH_MAX_N], ac[22];
  uint8_t  tb[(1 + SLH_MAX_A) * SLH_MAX_N];   /* one FORS tree sig */
  sha2_256_t th;

  base_2b(vi, md, a, k);

  /* The FORS_ROOTS address is already final (the loop below only moves
   * tree_height/tree_index), so start its hash now and fold in each root as it
   * appears — no k*n roots buffer. Open-codes h_t = sha2_256_tl, so like the
   * rest of this file's lean paths it is SHA-2 category 1 only. */
  adrs_set_type_and_clear_not_kp(var, ADRS_FORS_ROOTS);
  adrsc_22(var, ac);
  sha2_256_copy(&th, &var->sha2_256_pk_seed);
  sha2_256_update(&th, ac, 22);
  adrs_set_type_and_clear_not_kp(var, ADRS_FORS_TREE);   /* back for the loop */

  for (i = 0; i < k; i++) {
    uint8_t *sf = tb;

    /* generate tree i signature (fors_sign inner loop) */
    adrs_set_tree_index(var, (i << a) + vi[i]);
    prm->fors_hash(var, sf, 0);  sf += n;
    for (j = 0; j < a; j++) {
      s = (vi[i] >> j) ^ 1;
      fors_node(var, sf, (i << (a - j)) + s, j);
      sf += n;
    }
    sink(sctx, tb, (size_t)(1 + a) * n);      /* emit tree i sig */

    /* root of tree i from that sig (fors_pk_from_sig inner loop) */
    sf = tb;
    adrs_set_tree_height(var, 0);
    idx = (i << a) + vi[i];
    adrs_set_tree_index(var, idx);
    prm->h_f(var, node, sf);  sf += n;
    for (j = 0; j < a; j++) {
      adrs_set_tree_height(var, j + 1);
      adrs_set_tree_index(var, idx >> (j + 1));
      if (((vi[i] >> j) & 1) == 0) prm->h_h(var, node, node, sf);
      else                        prm->h_h(var, node, sf, node);
      sf += n;
    }
    sha2_256_update(&th, node, n);            /* fold root i in */
  }

  sha2_256_final_len(&th, pk_fors, n);
}

/* Streaming hypertree: emit one XMSS layer at a time, deriving the next-layer
 * message from the layer buffer we just emitted (so only 704B is ever live). */
#ifndef SLH_MIN_BUILD
static void ht_stream(slh_var_t *var, const uint8_t *pk_fors,
                      uint64_t i_tree, uint32_t i_leaf,
                      slh_sink_fn sink, void *sctx)
{
  const slh_param_t *prm = var->prm;
  size_t n = prm->n;
  uint32_t len = get_len(prm), hp = prm->hp, d = prm->d, j;
  size_t layer_sz = (size_t)(len + hp) * n;
  uint8_t layer[(SLH_MAX_LEN + SLH_MAX_HP) * SLH_MAX_N];
  uint8_t m[SLH_MAX_N];

  memcpy(m, pk_fors, n);

  adrs_zero(var);
  adrs_set_tree_address(var, i_tree);
  xmss_sign(var, layer, m, i_leaf);
  sink(sctx, layer, layer_sz);

  for (j = 1; j < d; j++) {
    xmss_pk_from_sig(var, m, i_leaf, layer, m);  /* root from just-emitted layer */
    i_leaf  = i_tree & ((1u << hp) - 1);
    i_tree >>= hp;
    adrs_set_layer_address(var, j);
    adrs_set_tree_address(var, i_tree);
    xmss_sign(var, layer, m, i_leaf);
    sink(sctx, layer, layer_sz);
  }
}

size_t slh_stream_sign(const uint8_t *sk, const uint8_t *m, size_t m_sz,
                       slh_sink_fn sink, void *sctx, const slh_param_t *prm)
{
  slh_var_t var;
  uint8_t digest[SLH_MAX_M];
  uint8_t R[SLH_MAX_N];
  uint8_t pk_fors[SLH_MAX_N];
  uint64_t i_tree = 0;
  uint32_t i_leaf = 0;
  const uint8_t *opt_rand;

  prm->mk_var(&var, NULL, sk, prm);
  opt_rand = var.pk_seed;                 /* deterministic variant */

  prm->prf_msg(&var, R, opt_rand, m, m_sz, NULL, SLH_CTX_SZ_NO_CONTEXT);
  prm->h_msg(&var, digest, R, m, m_sz, NULL, SLH_CTX_SZ_NO_CONTEXT);

  sink(sctx, R, prm->n);                  /* R is the first n signature bytes */

  split_digest(&i_tree, &i_leaf, digest, prm);
  adrs_zero(&var);
  adrs_set_tree_address(&var, i_tree);
  adrs_set_type_and_clear_not_kp(&var, ADRS_FORS_TREE);
  adrs_set_key_pair_address(&var, i_leaf);

  fors_stream(&var, pk_fors, digest, sink, sctx);
  ht_stream(&var, pk_fors, i_tree, i_leaf, sink, sctx);

  return slh_sig_sz(prm);
}

/* ---------------- streaming VERIFY ---------------- */

int slh_stream_verify(const uint8_t *pk, const uint8_t *m, size_t m_sz,
                      slh_src_fn src, void *ctx, const slh_param_t *prm)
{
  slh_var_t var;
  uint8_t digest[SLH_MAX_M];
  size_t n = prm->n;
  uint32_t a = prm->a, k = prm->k, len = get_len(prm), hp = prm->hp, d = prm->d;
  uint32_t vi[SLH_MAX_K], i, j, idx;
  uint64_t i_tree = 0; uint32_t i_leaf = 0;
  uint8_t R[SLH_MAX_N], pk_fors[SLH_MAX_N], nd[SLH_MAX_N];
  uint8_t roots[SLH_MAX_K * SLH_MAX_N];
  uint8_t tb[(1 + SLH_MAX_A) * SLH_MAX_N];
  uint8_t layer[(SLH_MAX_LEN + SLH_MAX_HP) * SLH_MAX_N];
  size_t off, tree_sz = (size_t)(1 + a) * n, layer_sz = (size_t)(len + hp) * n;

  prm->mk_var(&var, pk, NULL, prm);

  src(ctx, 0, R, n);                       /* R = first n bytes */
  prm->h_msg(&var, digest, R, m, m_sz, NULL, SLH_CTX_SZ_NO_CONTEXT);

  split_digest(&i_tree, &i_leaf, digest, prm);
  adrs_zero(&var);
  adrs_set_tree_address(&var, i_tree);
  adrs_set_type_and_clear_not_kp(&var, ADRS_FORS_TREE);
  adrs_set_key_pair_address(&var, i_leaf);

  /* FORS pk, one tree at a time */
  base_2b(vi, digest, a, k);
  off = n;
  for (i = 0; i < k; i++) {
    const uint8_t *sf = tb;
    uint8_t *node = roots + i * n;
    src(ctx, off, tb, tree_sz);  off += tree_sz;
    adrs_set_tree_height(&var, 0);
    idx = (i << a) + vi[i];
    adrs_set_tree_index(&var, idx);
    prm->h_f(&var, node, sf);  sf += n;
    for (j = 0; j < a; j++) {
      adrs_set_tree_height(&var, j + 1);
      adrs_set_tree_index(&var, idx >> (j + 1));
      if (((vi[i] >> j) & 1) == 0) prm->h_h(&var, node, node, sf);
      else                        prm->h_h(&var, node, sf, node);
      sf += n;
    }
  }
  adrs_set_type_and_clear_not_kp(&var, ADRS_FORS_ROOTS);
  prm->h_t(&var, pk_fors, roots, (size_t)k * n);

  /* HT verify, one layer at a time */
  adrs_zero(&var);
  adrs_set_tree_address(&var, i_tree);
  src(ctx, off, layer, layer_sz);  off += layer_sz;
  xmss_pk_from_sig(&var, nd, i_leaf, layer, pk_fors);
  for (j = 1; j < d; j++) {
    i_leaf  = i_tree & ((1u << hp) - 1);
    i_tree >>= hp;
    adrs_set_layer_address(&var, j);
    adrs_set_tree_address(&var, i_tree);
    src(ctx, off, layer, layer_sz);  off += layer_sz;
    xmss_pk_from_sig(&var, nd, i_leaf, layer, nd);
  }

  return memcmp(nd, var.pk_root, n) == 0;
}
#endif /* SLH_MIN_BUILD */

/* =====================================================================
 * RAM-LEAN variants for the Arduino UNO (~2KB RAM).
 *
 * The reference builds a full 35*16=560B WOTS public key in a buffer, then
 * hashes it (h_t). We instead hash the len chain-tops incrementally into a
 * running SHA-256, so no 560B buffer exists. Sign also avoids the 704B layer
 * buffer by re-deriving each tree root with xmss_node_lo (costs ~2x time).
 *
 * Incremental h_t replicates sha2_256_tl exactly:
 *   copy precomputed pk_seed state, absorb the 22-byte compressed WOTS_PK ADRS,
 *   absorb the len chain-tops in order, truncate to n. adrsc_22 (inline in
 *   slh_adrs.h) and the sha2_256 primitives are all visible/linkable here.
 * ===================================================================== */

/* base_2b / wots_csum, but writing bytes instead of uint32_t. Every FIPS 205
 * parameter set has lg_w = 4, so each value is a nibble; the reference's
 * uint32_t array would spend 140B of stack to hold 35 nibbles. Transcribed
 * from the reference with only the output type changed (valid for lg_w <= 8). */
static void base_2b_u8(uint8_t *v, const uint8_t *x, uint32_t b, size_t v_len)
{
  size_t i, j = 0;
  uint32_t l = 0, t = 0, m = (1u << b) - 1;

  for (i = 0; i < v_len; i++) {
    while (l < b) { t = (t << 8) + (uint32_t)x[j++]; l += 8; }
    l -= b;
    v[i] = (uint8_t)((t >> l) & m);
  }
}

static void wots_csum_u8(uint8_t *vm, const uint8_t *m, const slh_param_t *prm)
{
  uint32_t csum = 0, i, t;
  uint32_t len1 = get_len1(prm), len2 = gen_len2(prm);
  uint8_t buf[4];

  base_2b_u8(vm, m, prm->lg_w, len1);

  t = (1u << prm->lg_w) - 1;
  for (i = 0; i < len1; i++) csum += t - vm[i];
  csum <<= (8 - ((len2 * prm->lg_w) & 7)) & 7;

  t = (len2 * prm->lg_w + 7) / 8;
  memset(buf, 0, sizeof(buf));
  slh_tobyte(buf, csum, t);

  base_2b_u8(&vm[len1], buf, prm->lg_w, len2);
}

/* Signature reader: hands out the next piece of the signature straight from the
 * source. The signature is read strictly front-to-back, so verify never needs
 * more than one n-byte piece of it in RAM at a time. */
typedef struct {
  slh_src_fn src;
  void      *ctx;
  size_t     off;      /* how far into the signature we have read */
} slh_rd_t;

static void rd_next(slh_rd_t *rd, uint8_t *buf, size_t n)
{
  rd->src(rd->ctx, rd->off, buf, n);
  rd->off += n;
}

/* WOTS+ public-key leaf, hashed incrementally. If rd==NULL, generate the pk
 * from the secret (pkgen, s=w1 full chains); else derive it from the signature,
 * pulling each chain's n bytes from the source as it goes (so the len*n WOTS
 * signature is never buffered). Result (n bytes) -> out. */
static void wots_pk_leaf_inc(slh_var_t *var, uint8_t *out, uint32_t i_leaf,
                             slh_rd_t *rd, const uint8_t *m)
{
  const slh_param_t *prm = var->prm;
  size_t n = prm->n;
  uint32_t i, len = get_len(prm), w1 = (1u << prm->lg_w) - 1;
  uint8_t vm[SLH_MAX_LEN];
  uint8_t buf[SLH_MAX_N], cb[SLH_MAX_N], ac[22];
  sha2_256_t th;

  if (rd != NULL) wots_csum_u8(vm, m, prm);    /* verify: need chain lengths */

  adrs_set_key_pair_address(var, i_leaf);
  adrs_set_type_and_clear_not_kp(var, ADRS_WOTS_PK);
  adrsc_22(var, ac);
  sha2_256_copy(&th, &var->sha2_256_pk_seed);
  sha2_256_update(&th, ac, 22);

  adrs_set_type_and_clear_not_kp(var, ADRS_WOTS_HASH);
  adrs_set_key_pair_address(var, i_leaf);
  for (i = 0; i < len; i++) {
    adrs_set_chain_address(var, i);
    if (rd == NULL) {
      prm->wots_chain(var, buf, w1);                                /* pkgen */
    } else {
      rd_next(rd, cb, n);                      /* this chain's signature bytes */
      prm->chain(var, buf, cb, vm[i], w1 - vm[i]);
    }
    sha2_256_update(&th, buf, n);
  }
  sha2_256_final_len(&th, out, n);
}

/* Root of a Merkle subtree (like xmss_node) but with incremental WOTS leaves;
 * no 560B tmp — only the small height stack h[hp][n]. */
static void xmss_node_lo(slh_var_t *var, uint8_t *node, uint32_t i, uint32_t z)
{
  const slh_param_t *prm = var->prm;
  uint32_t j, k;
  int p = -1;
  uint8_t h[SLH_MAX_HP][SLH_MAX_N], *h0;

  i <<= z;
  for (j = 0; j < (1u << z); j++) {
    h0 = p >= 0 ? h[p] : node;
    p++;
    wots_pk_leaf_inc(var, h0, i, NULL, NULL);
    for (k = 0; (j >> k) & 1; k++) {
      adrs_set_type_and_clear(var, ADRS_TREE);
      adrs_set_tree_height(var, k + 1);
      adrs_set_tree_index(var, i >> (k + 1));
      p--;
      h0 = p >= 1 ? h[p - 1] : node;
      prm->h_h(var, h0, h0, h[p]);
    }
    i++;
  }
}

/* Emit one XMSS layer's signature (WOTS sig then auth path) piece by piece. */
static void xmss_sign_emit(slh_var_t *var, const uint8_t *m, uint32_t idx,
                           slh_sink_fn sink, void *sctx)
{
  const slh_param_t *prm = var->prm;
  size_t n = prm->n;
  uint32_t i, j, len = get_len(prm);
  uint8_t vm[SLH_MAX_LEN];
  uint8_t buf[SLH_MAX_N];

  /* WOTS+ signature on m */
  adrs_set_type_and_clear_not_kp(var, ADRS_WOTS_HASH);
  adrs_set_key_pair_address(var, idx);
  wots_csum_u8(vm, m, prm);
  for (i = 0; i < len; i++) {
    adrs_set_chain_address(var, i);
    prm->wots_chain(var, buf, vm[i]);
    sink(sctx, buf, n);
  }
  /* authentication path */
  for (j = 0; j < prm->hp; j++) {
    xmss_node_lo(var, buf, (idx >> j) ^ 1, j);
    sink(sctx, buf, n);
  }
}

/* RAM-lean streaming sign: no 560B/704B buffers. Re-derives each tree root. */
size_t slh_stream_sign_lo(const uint8_t *sk, const uint8_t *m, size_t m_sz,
                          slh_sink_fn sink, void *sctx, const slh_param_t *prm)
{
  slh_var_t var;
  uint8_t digest[SLH_MAX_M], R[SLH_MAX_N], pk_fors[SLH_MAX_N], mm[SLH_MAX_N];
  uint64_t i_tree = 0;
  uint32_t i_leaf = 0, hp = prm->hp, d = prm->d, j;

  prm->mk_var(&var, NULL, sk, prm);
  prm->prf_msg(&var, R, var.pk_seed, m, m_sz, NULL, SLH_CTX_SZ_NO_CONTEXT);
  prm->h_msg(&var, digest, R, m, m_sz, NULL, SLH_CTX_SZ_NO_CONTEXT);
  sink(sctx, R, prm->n);

  split_digest(&i_tree, &i_leaf, digest, prm);

  /* FORS (already lean: per-tree buffers) */
  adrs_zero(&var);
  adrs_set_tree_address(&var, i_tree);
  adrs_set_type_and_clear_not_kp(&var, ADRS_FORS_TREE);
  adrs_set_key_pair_address(&var, i_leaf);
  fors_stream(&var, pk_fors, digest, sink, sctx);

  /* Hypertree, one layer at a time, root re-derived (no layer buffer) */
  memcpy(mm, pk_fors, prm->n);
  adrs_zero(&var);
  adrs_set_layer_address(&var, 0);
  adrs_set_tree_address(&var, i_tree);
  xmss_sign_emit(&var, mm, i_leaf, sink, sctx);
  for (j = 1; j < d; j++) {
    adrs_zero(&var);
    adrs_set_layer_address(&var, j - 1);
    adrs_set_tree_address(&var, i_tree);
    xmss_node_lo(&var, mm, 0, hp);             /* root of layer j-1 tree */
    i_leaf  = i_tree & ((1u << hp) - 1);
    i_tree >>= hp;
    adrs_zero(&var);
    adrs_set_layer_address(&var, j);
    adrs_set_tree_address(&var, i_tree);
    xmss_sign_emit(&var, mm, i_leaf, sink, sctx);
  }
  return slh_sig_sz(prm);
}

/* XMSS pk-from-sig with incremental WOTS, reading the layer straight from the
 * source: the WOTS signature then the auth path, in order, n bytes at a time.
 * No 560B tmp and no 704B layer buffer. */
static void xmss_pk_from_sig_lo(slh_var_t *var, uint8_t *root, uint32_t idx,
                                slh_rd_t *rd, const uint8_t *m)
{
  const slh_param_t *prm = var->prm;
  size_t n = prm->n;
  uint32_t k, hp = prm->hp;
  uint8_t auth[SLH_MAX_N];

  wots_pk_leaf_inc(var, root, idx, rd, m);   /* eats the len*n WOTS signature */
  adrs_set_type_and_clear(var, ADRS_TREE);
  for (k = 0; k < hp; k++) {
    rd_next(rd, auth, n);                    /* next auth-path node */
    adrs_set_tree_height(var, k + 1);
    adrs_set_tree_index(var, idx >> (k + 1));
    if (((idx >> k) & 1) == 0) prm->h_h(var, root, root, auth);
    else                       prm->h_h(var, root, auth, root);
  }
}

/* RAM-lean streaming verify: no layer buffer and no roots buffer. The whole
 * 7856B signature is pulled in n-byte pieces, in order, and thrown away as it
 * is consumed. Peak RAM is a handful of n-byte scratch buffers.
 *
 * Like the rest of this file's lean paths, the incremental FORS-roots hash
 * below open-codes h_t = sha2_256_tl, so this is SHA-2 category-1 only
 * (128s/128f) — the same assumption wots_pk_leaf_inc already makes. */
int slh_stream_verify_lo(const uint8_t *pk, const uint8_t *m, size_t m_sz,
                         slh_src_fn src, void *ctx, const slh_param_t *prm)
{
  slh_var_t var;
  slh_rd_t rd;
  uint8_t digest[SLH_MAX_M], R[SLH_MAX_N], pk_fors[SLH_MAX_N], nd[SLH_MAX_N];
  uint8_t sf[SLH_MAX_N], ac[22];
  sha2_256_t th;
  uint32_t vi[SLH_MAX_K], i, j, idx;
  uint64_t i_tree = 0; uint32_t i_leaf = 0;
  size_t n = prm->n;
  uint32_t a = prm->a, k = prm->k, hp = prm->hp, d = prm->d;

  prm->mk_var(&var, pk, NULL, prm);

  rd.src = src; rd.ctx = ctx; rd.off = 0;
  rd_next(&rd, R, n);                          /* R = first n bytes */
  prm->h_msg(&var, digest, R, m, m_sz, NULL, SLH_CTX_SZ_NO_CONTEXT);

  split_digest(&i_tree, &i_leaf, digest, prm);
  adrs_zero(&var);
  adrs_set_tree_address(&var, i_tree);
  adrs_set_type_and_clear_not_kp(&var, ADRS_FORS_TREE);
  adrs_set_key_pair_address(&var, i_leaf);

  /* The FORS_ROOTS address is already final here — the tree loop below only
   * moves tree_height/tree_index — so start its hash now and fold in each root
   * as it appears, instead of parking all k roots in RAM. */
  adrs_set_type_and_clear_not_kp(&var, ADRS_FORS_ROOTS);
  adrsc_22(&var, ac);
  sha2_256_copy(&th, &var.sha2_256_pk_seed);
  sha2_256_update(&th, ac, 22);
  adrs_set_type_and_clear_not_kp(&var, ADRS_FORS_TREE);   /* back for the loop */

  /* FORS: one tree at a time, one node at a time. */
  base_2b(vi, digest, a, k);
  for (i = 0; i < k; i++) {
    idx = (i << a) + vi[i];
    adrs_set_tree_height(&var, 0);
    adrs_set_tree_index(&var, idx);
    rd_next(&rd, sf, n);                       /* leaf */
    prm->h_f(&var, nd, sf);
    for (j = 0; j < a; j++) {
      rd_next(&rd, sf, n);                     /* auth node */
      adrs_set_tree_height(&var, j + 1);
      adrs_set_tree_index(&var, idx >> (j + 1));
      if (((vi[i] >> j) & 1) == 0) prm->h_h(&var, nd, nd, sf);
      else                        prm->h_h(&var, nd, sf, nd);
    }
    sha2_256_update(&th, nd, n);               /* fold root i in */
  }
  sha2_256_final_len(&th, pk_fors, n);

  /* Hypertree: one layer at a time, each read straight from the source. */
  adrs_zero(&var);
  adrs_set_tree_address(&var, i_tree);
  xmss_pk_from_sig_lo(&var, nd, i_leaf, &rd, pk_fors);
  for (j = 1; j < d; j++) {
    i_leaf  = i_tree & ((1u << hp) - 1);
    i_tree >>= hp;
    adrs_set_layer_address(&var, j);
    adrs_set_tree_address(&var, i_tree);
    xmss_pk_from_sig_lo(&var, nd, i_leaf, &rd, nd);
  }
  return memcmp(nd, var.pk_root, n) == 0;
}
