/*
 * Copyright (c) The slhdsa-c project authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */

/* === Internal parameter definition structure. */

#ifndef _SLH_VAR_H_
#define _SLH_VAR_H_

#include "sha2_api.h"
#include "slh_param.h"

/* some structural sizes */

#ifdef SLH_EXPERIMENTAL

/* a and hp adjusted to facilitate experimental parameter sets */
#define SLH_MAX_N 16
#define SLH_MAX_LEN (2 * SLH_MAX_N + 3)
#define SLH_MAX_K 14
#define SLH_MAX_HP 20
#define SLH_MAX_A 24
#define SLH_MAX_M 30

#else /* !SLH_EXPERIMENTAL */

/* Tightened to SLH-DSA-SHA2-128f ONLY (n=16, h=66, d=22, hp=3, a=6, k=33,
 * m=34). These bound every stack array in the streaming code, so they must be
 * exact for the one parameter set this sketch builds — the generic FIPS 205
 * maxima would waste RAM we do not have.
 *
 * Note how 128f differs from 128s: more FORS trees but much SHALLOWER ones
 * (k 14->33, a 12->6) and a taller hypertree of tiny subtrees (d 7->22,
 * hp 9->3). That is exactly why it signs ~20x faster and its signature is
 * ~2x bigger. */
#define SLH_MAX_N 16
#define SLH_MAX_LEN (2 * SLH_MAX_N + 3)
#define SLH_MAX_K 33
#define SLH_MAX_HP 3
#define SLH_MAX_A 6
#define SLH_MAX_M 34

#endif

/* context */
struct slh_var_s
{
  const slh_param_t *prm;
  uint8_t sk_seed[SLH_MAX_N];
  uint8_t sk_prf[SLH_MAX_N];
  uint8_t pk_seed[SLH_MAX_N];
  uint8_t pk_root[SLH_MAX_N];

  adrs_t *adrs;  /* regular pointer */
  adrs_t t_adrs; /* local ADRS buffer */

  /* precomputed values */
  sha2_256_t sha2_256_pk_seed;
#ifndef SLH_NO_SHA512
  sha2_512_t sha2_512_pk_seed;
#endif
};

/* === Lower-level functions */

/* Core signing function (of a randomized digest) with initialized context. */
size_t slh_do_sign(slh_var_t *var, uint8_t *sig, const uint8_t *digest);

/* _SLH_VAR_H_ */
#endif
