/* Minimal shim so the slhdsa-c core compiles standalone (outside liboqs).
   The core only uses the OQS_API macro from <oqs/oqs.h>; define it empty. */
#ifndef _OQS_SHIM_H_
#define _OQS_SHIM_H_
#define OQS_API
#endif
