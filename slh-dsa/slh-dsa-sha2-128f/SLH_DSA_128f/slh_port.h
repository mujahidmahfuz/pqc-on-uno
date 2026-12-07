/* slh_port.h — build configuration for SLH-DSA-SHA2-128f on the Arduino UNO.
 *
 * OQS_API        : the reference's only external dependency; define it empty.
 * SLH_NO_SHA512  : 128f uses SHA-256 for everything. Compiling SHA-512 costs
 *                  huge flash (64-bit code) AND ~640B RAM (its K[80] constant
 *                  table lives in RAM on AVR). All SHA-512 code + the 192/256
 *                  parameter sets are guarded out and sha2_512.c is not built.
 * SLH_MIN_BUILD  : on the actual device, strip the unused public API
 *                  (keygen / sign_internal / verify_internal / slh_sign /
 *                  slh_verify and the non-lean stream variants). Those are
 *                  externally visible, so the linker keeps them and everything
 *                  they pull in; #if-ing them out lets their static callees be
 *                  garbage-collected. Host validation builds (no ARDUINO) keep
 *                  them so the PC test harness still links.
 */
#ifndef SLH_PORT_H
#define SLH_PORT_H
#define OQS_API
#define SLH_NO_SHA512
#ifdef ARDUINO
#define SLH_MIN_BUILD
#endif
#endif
