// slicec.h — Slice Engine C ABI
//
// Content-defined chunking (CDC) + systematic Cauchy Reed-Solomon parity
// over GF(256). Deniro "Substitute" leg, slice core.
//
// Memory model: every buffer is caller-allocated, every buffer is
// caller-freed. The engine never allocates, never retains, never frees a
// pointer it did not receive. This makes the FFI boundary with Rust safe
// and makes the engine embeddable anywhere (nodes, gateways, devices).
//
// License: AGPL-3.0-or-later (c) Deniro / fe99lo
#ifndef SLICEC_H
#define SLICEC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SLICEC_OK 0
#define SLICEC_ERR_ARGS -1          /* bad arguments (k+m > 255, len 0, ...) */
#define SLICEC_ERR_TOOMANY -2       /* caller output array too small         */
#define SLICEC_ERR_UNRECOVERABLE -3 /* not enough surviving slices           */

/* Returns 0 (SLICEC_OK) when the library passed its internal GF and
 * chunk-boundary self-checks; nonzero otherwise. Call once at startup. */
int sl_selftest(void);

/* Plan CDC chunk boundaries over `len` bytes.
 *
 *   target : desired average slice size in bytes (e.g. 4096)
 *   min    : no cut before this many bytes (e.g. 1024)
 *   max    : hard cut at this many bytes  (e.g. 16384)
 *
 * Writes byte offsets into out_offsets and lengths into out_lens, up to
 * max_slices entries; *out_n receives the real count. Offsets are strictly
 * increasing, lens sum to len, and every lens[i] is within [1, max].
 * Returns SLICEC_OK, SLICEC_ERR_ARGS, or SLICEC_ERR_TOOMANY. */
int sl_plan_buffer(const uint8_t* in, size_t len, size_t target, size_t min,
                   size_t max, size_t* out_offsets, size_t* out_lens,
                   size_t max_slices, size_t* out_n);

/* Systematic Reed-Solomon parity encode (Cauchy matrix over GF(256)).
 *
 *   data       : k pointers, each slice padded to slice_len bytes
 *   out_parity : caller buffer of m * slice_len bytes; parity row i is
 *                written at out_parity + i * slice_len
 *
 * Any k of the k+m slices reconstruct the object (MDS property). */
int sl_parity_encode(const uint8_t* const* data, size_t k, size_t m,
                     size_t slice_len, uint8_t* out_parity);

/* In-place reconstruction with an explicit loss mask.
 *
 *   slices : k+m pointers, in order (0..k-1 data, k..k+m-1 parity). Every
 *            pointer must reference caller-provided writable memory of
 *            slice_len bytes.
 *   lost   : k+m ints; lost[i] != 0 marks slice i as lost — its current
 *            contents are ignored and the rebuilt slice is written back
 *            into slices[i].
 *
 * Requires at least k surviving slices and that the number of lost DATA
 * slices does not exceed the number of surviving PARITY slices.
 * Returns SLICEC_OK or SLICEC_ERR_UNRECOVERABLE. */
int sl_parity_reconstruct(uint8_t* const* slices, const int* lost, size_t k,
                          size_t m, size_t slice_len);

/* GF(256) field sanity for external harnesses: returns 1 if
 * a*a_inv == 1 for all nonzero a and multiplication is commutative. */
int sl_gf_ok(void);

const char* sl_version(void);

#ifdef __cplusplus
}
#endif
#endif /* SLICEC_H */
