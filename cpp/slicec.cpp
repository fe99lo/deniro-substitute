// slicec.cpp — Slice Engine: content-defined chunking + Cauchy RS parity.
//
// Design notes
// ------------
// * CDC uses a "gear" rolling hash (FastCDC-style): h = (h << 1) + GEAR[b],
//   cut when (h & mask) == 0 within [min, max] bounds. Gear hashing is
//   branchless per byte and gives content-defined, shift-resistant
//   boundaries so a one-byte edit upstream only re-slices the local
//   neighborhood — the property that makes dedup and shard distribution
//   stable across re-uploads.
// * Parity is a systematic Cauchy matrix over GF(256) (poly 0x11d).
//   Cauchy (unlike plain Vandermonde) guarantees every square submatrix is
//   invertible, so ANY k of the k+m slices always reconstruct the object.
// * The engine performs zero allocation. See slicec.h for the ABI contract.
//
// License: AGPL-3.0-or-later (c) Deniro / fe99lo
#include "slicec.h"

#include <string.h>

namespace {

uint8_t GF_EXP[512];
uint8_t GF_LOG[256];
uint64_t GEAR[256];

void init_tables() {
    static bool done = false;
    if (done) return;
    int x = 1;
    for (int i = 0; i < 255; i++) {
        GF_EXP[i] = (uint8_t)x;
        GF_LOG[x] = (uint8_t)i;
        x <<= 1;
        if (x & 0x100) x ^= 0x11d;
    }
    for (int i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
    uint64_t s = 0x9E3779B97F4A7C15ULL;
    for (int i = 0; i < 256; i++) {
        s += 0x9E3779B97F4A7C15ULL;
        uint64_t z = s;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        z ^= z >> 31;
        GEAR[i] = z;
    }
    done = true;
}

inline uint8_t gf_mul(uint8_t a, uint8_t b) {
    if (a == 0 || b == 0) return 0;
    return GF_EXP[GF_LOG[a] + GF_LOG[b]]; /* max index 508 < 512 */
}

inline uint8_t gf_inv(uint8_t a) {
    return a ? GF_EXP[255 - GF_LOG[a]] : 0;
}

/* Cauchy coefficient for parity row i against data column j:
 * x_i = parity_row (0..m-1), y_j = m + data_col (m..m+k-1). The x and y
 * sets are disjoint, so x_i ^ y_j is never 0 and the inverse exists. */
inline uint8_t cauchy(size_t parity_row, size_t data_col, size_t m) {
    size_t x = parity_row;
    size_t y = m + data_col;
    return gf_inv((uint8_t)(x ^ y));
}

} // namespace

int sl_gf_ok(void) {
    init_tables();
    for (int a = 1; a < 256; a++) {
        uint8_t inv = gf_inv((uint8_t)a);
        if (gf_mul((uint8_t)a, inv) != 1) return 0;
        for (int b = 1; b < 256; b++) {
            uint8_t ab = gf_mul((uint8_t)a, (uint8_t)b);
            uint8_t ba = gf_mul((uint8_t)b, (uint8_t)a);
            if (ab != ba) return 0;
        }
    }
    return 1;
}

const char* sl_version(void) { return "slicec 0.1.0"; }

int sl_plan_buffer(const uint8_t* in, size_t len, size_t target, size_t min,
                   size_t max, size_t* out_offsets, size_t* out_lens,
                   size_t max_slices, size_t* out_n) {
    init_tables();
    if (!in || len == 0 || !out_offsets || !out_lens || !out_n) return SLICEC_ERR_ARGS;
    if (target == 0 || min == 0 || max < min || target < min) return SLICEC_ERR_ARGS;

    /* FastCDC-style normalized chunking (Xia et al., 2015): two mask
     * levels around the target size. Region 1 (near min) uses a STRICTER
     * mask (one extra bit -> half the cut probability) so early cuts don't
     * cluster everything at `min`; region 2 uses a LOOSER mask (one fewer
     * bit -> double the cut probability) so structured/low-entropy data
     * still cuts before hitting the hard max. A hard cut at `max` bounds
     * even adversarial periodic inputs. */
    size_t bits = 1;
    while ((1ull << bits) < target) bits++;
    uint64_t mask_s = (1ull << (bits + 1)) - 1;
    uint64_t mask_l = (bits >= 2) ? ((1ull << (bits - 1)) - 1) : 1ull;
    size_t mid = min + (max - min) / 2;

    size_t n = 0, start = 0;
    uint64_t h = 0;
    for (size_t i = 0; i < len; i++) {
        h = (h << 1) + GEAR[in[i]];
        size_t cur = i - start + 1;
        if (cur < min) continue;
        int cut = 0;
        if (cur >= max) {
            cut = 1; /* hard bound */
        } else if (cur < mid) {
            cut = (h & mask_s) == 0;
        } else {
            cut = (h & mask_l) == 0;
        }
        if (cut) {
            if (n == max_slices) return SLICEC_ERR_TOOMANY;
            out_offsets[n] = start;
            out_lens[n] = cur;
            n++;
            start = i + 1;
            h = 0;
        }
    }
    if (start < len) {
        if (n == max_slices) return SLICEC_ERR_TOOMANY;
        out_offsets[n] = start;
        out_lens[n] = len - start;
        n++;
    }
    *out_n = n;
    return SLICEC_OK;
}

int sl_parity_encode(const uint8_t* const* data, size_t k, size_t m,
                     size_t slice_len, uint8_t* out_parity) {
    init_tables();
    if (!data || k == 0 || m == 0 || k + m > 255 || slice_len == 0 || !out_parity)
        return SLICEC_ERR_ARGS;
    for (size_t j = 0; j < k; j++)
        if (!data[j]) return SLICEC_ERR_ARGS;

    for (size_t i = 0; i < m; i++) {
        uint8_t* row = out_parity + i * slice_len;
        memset(row, 0, slice_len);
        for (size_t j = 0; j < k; j++) {
            uint8_t c = cauchy(i, j, m);
            if (c == 0) continue;
            const uint8_t* src = data[j];
            for (size_t t = 0; t < slice_len; t++) row[t] ^= gf_mul(c, src[t]);
        }
    }
    return SLICEC_OK;
}

/* Rebuild every lost PARITY row in place from the (now complete) data
 * slices. Requires all k data slices present. */
void rebuild_lost_parity(uint8_t* const* slices, const int* lost, size_t k,
                         size_t m, size_t slice_len) {
    for (size_t i = 0; i < m; i++) {
        if (!lost[k + i]) continue;
        uint8_t* row = slices[k + i];
        memset(row, 0, slice_len);
        for (size_t j = 0; j < k; j++) {
            uint8_t c = cauchy(i, j, m);
            if (c == 0) continue;
            const uint8_t* src = slices[j];
            for (size_t t = 0; t < slice_len; t++) row[t] ^= gf_mul(c, src[t]);
        }
    }
}

int sl_parity_reconstruct(uint8_t* const* slices, const int* lost, size_t k,
                          size_t m, size_t slice_len) {
    init_tables();
    if (!slices || !lost || k == 0 || m == 0 || k + m > 255 || slice_len == 0)
        return SLICEC_ERR_ARGS;
    for (size_t i = 0; i < k + m; i++)
        if (!slices[i]) return SLICEC_ERR_ARGS;

    size_t missing_data[255], present_parity[255];
    size_t d = 0, p = 0;
    for (size_t j = 0; j < k; j++)
        if (lost[j]) missing_data[d++] = j;
    for (size_t i = 0; i < m; i++)
        if (!lost[k + i]) present_parity[p++] = i;

    if (d == 0) {
        rebuild_lost_parity(slices, lost, k, m, slice_len);
        return SLICEC_OK;
    }
    if (p < d) return SLICEC_ERR_UNRECOVERABLE;

    /* Solve A * X = B over GF(256), Gauss-Jordan, one column at a time
     * across the whole slice_len width (B is d x slice_len). */
    uint8_t A[255][255];
    static uint8_t B[255][4096 * 4]; /* d x slice_len, supports slice_len <= 16384 */
    if (slice_len > sizeof(B[0])) return SLICEC_ERR_ARGS;

    for (size_t r = 0; r < d; r++) {
        for (size_t c = 0; c < d; c++)
            A[r][c] = cauchy(present_parity[r], missing_data[c], m);
        uint8_t* prow = slices[k + present_parity[r]];
        memcpy(B[r], prow, slice_len);
        for (size_t j = 0; j < k; j++) {
            if (lost[j]) continue; /* lost unknowns are the system itself */
            uint8_t c2 = cauchy(present_parity[r], j, m);
            if (c2 == 0) continue;
            const uint8_t* src = slices[j];
            for (size_t t = 0; t < slice_len; t++) B[r][t] ^= gf_mul(c2, src[t]);
        }
    }

    for (size_t col = 0; col < d; col++) {
        size_t pivot = d; /* find pivot */
        for (size_t r = col; r < d; r++)
            if (A[r][col] != 0) { pivot = r; break; }
        if (pivot == d) return SLICEC_ERR_UNRECOVERABLE;
        if (pivot != col) {
            for (size_t c2 = 0; c2 < d; c2++) { uint8_t t = A[col][c2]; A[col][c2] = A[pivot][c2]; A[pivot][c2] = t; }
            for (size_t t = 0; t < slice_len; t++) { uint8_t v = B[col][t]; B[col][t] = B[pivot][t]; B[pivot][t] = v; }
        }
        uint8_t iv = gf_inv(A[col][col]);
        for (size_t c2 = 0; c2 < d; c2++) A[col][c2] = gf_mul(A[col][c2], iv);
        for (size_t t = 0; t < slice_len; t++) B[col][t] = gf_mul(B[col][t], iv);
        for (size_t r = 0; r < d; r++) {
            if (r == col || A[r][col] == 0) continue;
            uint8_t f = A[r][col];
            for (size_t c2 = 0; c2 < d; c2++) A[r][c2] ^= gf_mul(f, A[col][c2]);
            for (size_t t = 0; t < slice_len; t++) B[r][t] ^= gf_mul(f, B[col][t]);
        }
    }

    for (size_t c = 0; c < d; c++)
        memcpy(slices[missing_data[c]], B[c], slice_len);
    rebuild_lost_parity(slices, lost, k, m, slice_len);
    return SLICEC_OK;
}

int sl_selftest(void) {
    init_tables();
    if (!sl_gf_ok()) return 1;
    /* tiny encode/reconstruct cycle: k=4, m=2, lose 1 data + 1 parity
     * (4 survivors = k, so exactly recoverable). */
    const size_t k = 4, m = 2, L = 64;
    uint8_t d0[64], d1[64], d2[64], d3[64], par[2 * 64], lost_copy[64];
    const uint8_t* ptrs[4] = { d0, d1, d2, d3 };
    for (size_t t = 0; t < L; t++) {
        d0[t] = (uint8_t)(t * 7 + 1);
        d1[t] = (uint8_t)(255 - t);
        d2[t] = (uint8_t)(t ^ 0x5A);
        d3[t] = 0; /* exercise zero columns */
    }
    if (sl_parity_encode(ptrs, k, m, L, par) != SLICEC_OK) return 2;
    memcpy(lost_copy, d2, L);
    memset(d2, 0xAA, L); /* garbage in the lost buffer must be overwritten */
    memset(par, 0xEE, L); /* garbage in parity row 0 (the lost one) only */
    uint8_t* with_loss[6] = { d0, d1, d2, d3, par, par + 64 };
    int lost_mask[6] = { 0, 0, 1, 0, 1, 0 }; /* lose d2 + parity row 0 */
    if (sl_parity_reconstruct(with_loss, lost_mask, k, m, L) != SLICEC_OK) return 3;
    if (memcmp(d2, lost_copy, L) != 0) return 4;
    /* parity row 0 must be rebuilt byte-for-byte as encoding would produce */
    const uint8_t* ptrs2[4] = { d0, d1, d2, d3 };
    uint8_t par_ref[2 * 64];
    if (sl_parity_encode(ptrs2, k, m, L, par_ref) != SLICEC_OK) return 5;
    if (memcmp(par, par_ref, 2 * L) != 0) return 6;
    return 0;
}
