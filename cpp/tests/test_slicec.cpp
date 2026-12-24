// test_slicec.cpp — standalone C++ test harness for the Slice Engine.
// Compile: g++ -std=c++17 -O2 -Wall -Wextra -Icpp cpp/tests/test_slicec.cpp cpp/slicec.cpp -o slicec_test
// License: AGPL-3.0-or-later (c) Deniro / fe99lo
#include "../slicec.h"

#include <cstdio>
#include <cstring>
#include <random>
#include <vector>

static int failures = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL %s:%d  %s\n", __FILE__, __LINE__, msg);      \
            failures++;                                                        \
        }                                                                      \
    } while (0)

static std::vector<uint8_t> mixed_buffer(size_t n, uint64_t seed) {
    /* adversarial-ish mix: runs of zeros, repeated patterns, random bytes */
    std::vector<uint8_t> v(n);
    std::mt19937_64 rng(seed);
    size_t i = 0;
    while (i < n) {
        int kind = (int)(rng() % 3);
        size_t run = 64 + (rng() % 2048);
        if (i + run > n) run = n - i;
        if (kind == 0) memset(&v[i], 0, run);
        else if (kind == 1) { uint8_t b = (uint8_t)rng(); memset(&v[i], b, run); }
        else for (size_t t = 0; t < run; t++) v[i + t] = (uint8_t)(rng() >> 32);
        i += run;
    }
    return v;
}

static std::vector<uint8_t> random_buffer(size_t n, uint64_t seed) {
    std::vector<uint8_t> v(n);
    std::mt19937_64 rng(seed);
    for (auto& b : v) b = (uint8_t)(rng() >> 32);
    return v;
}

static void test_plan() {
    auto buf = mixed_buffer(100 * 1024, 42);
    std::vector<size_t> offs(buf.size() + 2), lens(buf.size() + 2);
    size_t n = 0;
    int rc = sl_plan_buffer(buf.data(), buf.size(), 4096, 1024, 16384,
                            offs.data(), lens.data(), lens.size(), &n);
    CHECK(rc == SLICEC_OK, "plan rc");
    CHECK(n > 5 && n < 200, "plan slice count sane");
    size_t sum = 0;
    for (size_t i = 0; i < n; i++) {
        CHECK(lens[i] >= 1 && lens[i] <= 16384, "slice len in [1,max]");
        if (i > 0) CHECK(offs[i] == offs[i - 1] + lens[i - 1], "offsets contiguous");
        sum += lens[i];
    }
    CHECK(sum == buf.size(), "lens sum to len");

    /* pathological: all zeros (constant gear input) — must still terminate */
    std::vector<uint8_t> zeros(8192, 0);
    size_t nz = 0;
    rc = sl_plan_buffer(zeros.data(), zeros.size(), 4096, 1024, 16384, offs.data(),
                        lens.data(), lens.size(), &nz);
    CHECK(rc == SLICEC_OK && nz >= 1, "plan on zeros");
    /* pathological: 10 bytes total (below min) -> single slice */
    size_t nsmall = 0;
    rc = sl_plan_buffer(buf.data(), 10, 4096, 1024, 16384, offs.data(), lens.data(),
                        lens.size(), &nsmall);
    CHECK(rc == SLICEC_OK && nsmall == 1 && lens[0] == 10, "sub-min buffer single slice");
    /* error paths */
    rc = sl_plan_buffer(nullptr, 10, 4096, 1024, 16384, offs.data(), lens.data(),
                        lens.size(), &nsmall);
    CHECK(rc == SLICEC_ERR_ARGS, "plan null rejected");
    rc = sl_plan_buffer(buf.data(), 10, 4096, 1024, 16384, offs.data(), lens.data(),
                        0, &nsmall);
    CHECK(rc == SLICEC_ERR_TOOMANY, "plan capacity honored");
}

static void test_rs() {
    const size_t k = 10, m = 3, L = 4096;
    std::vector<std::vector<uint8_t>> data(k);
    for (auto& d : data) {
        d.resize(L);
        for (auto& b : d) b = (uint8_t)rand();
    }
    std::vector<uint8_t> parity(m * L);
    std::vector<const uint8_t*> ptrs(k);
    for (size_t j = 0; j < k; j++) ptrs[j] = data[j].data();
    int rc = sl_parity_encode(ptrs.data(), k, m, L, parity.data());
    CHECK(rc == SLICEC_OK, "encode rc");

    std::vector<std::vector<uint8_t>> golden = data;

    /* lose 2 data slices + 1 parity slice */
    std::vector<uint8_t> scratch2(L), scratchp(L);
    memset(scratch2.data(), 0xEE, L);
    memset(scratchp.data(), 0xEE, L);
    std::vector<uint8_t*> loss(k + m);
    std::vector<int> lost(k + m, 0);
    for (size_t j = 0; j < k; j++) loss[j] = data[j].data();
    loss[2] = scratch2.data();  lost[2] = 1;
    loss[k] = scratchp.data();  lost[k] = 1;          /* parity row 0 lost */
    loss[k + 1] = parity.data() + L;                  /* parity row 1 present */
    loss[k + 2] = parity.data() + 2 * L;              /* parity row 2 present */
    rc = sl_parity_reconstruct(loss.data(), lost.data(), k, m, L);
    CHECK(rc == SLICEC_OK, "reconstruct rc");
    CHECK(memcmp(loss[2], golden[2].data(), L) == 0, "data slice 2 rebuilt");
    CHECK(memcmp(loss[k], parity.data(), L) == 0, "parity slice 0 rebuilt");

    /* lose parity only -> no-op ok */
    std::vector<int> lost2(k + m, 0);
    for (size_t i = k; i < k + m; i++) lost2[i] = 1;
    rc = sl_parity_reconstruct(loss.data(), lost2.data(), k, m, L);
    CHECK(rc == SLICEC_OK, "parity-only loss ok");

    /* unrecoverable: lose 2 data + 2 parity (only 1 parity equation left) */
    std::vector<uint8_t*> loss3(k + m);
    std::vector<int> lost3(k + m, 0);
    for (size_t j = 0; j < k; j++) loss3[j] = data[j].data();
    for (size_t i = 0; i < m; i++) loss3[k + i] = scratchp.data();
    lost3[2] = 1; lost3[3] = 1;             /* two data slices lost */
    lost3[k] = 1; lost3[k + 1] = 1;         /* two parity rows lost */
    rc = sl_parity_reconstruct(loss3.data(), lost3.data(), k, m, L);
    CHECK(rc == SLICEC_ERR_UNRECOVERABLE, "2data+2parity of k10m3 unrecoverable");
}

static void test_rs_edge() {
    /* k=1 m=1, tiny slices */
    const size_t L = 8;
    uint8_t a[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    const uint8_t* ptrs[1] = {a};
    uint8_t par[8];
    CHECK(sl_parity_encode(ptrs, 1, 1, L, par) == SLICEC_OK, "k1 encode");
    uint8_t lostbuf[8];
    uint8_t* loss[2] = {lostbuf, par};
    int lost[2] = {1, 0};
    memcpy(lostbuf, par, L);
    memset(lostbuf, 0, L);
    CHECK(sl_parity_reconstruct(loss, lost, 1, 1, L) == SLICEC_OK, "k1 reconstruct");
    CHECK(memcmp(lostbuf, a, L) == 0, "k1 rebuilt matches");
}

static void test_full_pipeline() {
    /* plan -> slice -> pad -> encode -> lose -> reconstruct -> reassemble */
    auto buf = random_buffer(64 * 1024, 7);
    const size_t target = 2048, min = 512, max = 8192, m = 2;
    std::vector<size_t> offs(buf.size() + 2), lens(buf.size() + 2);
    size_t n = 0;
    CHECK(sl_plan_buffer(buf.data(), buf.size(), target, min, max, offs.data(),
                         lens.data(), lens.size(), &n) == SLICEC_OK,
          "pipeline plan");
    CHECK(n >= 2, "enough slices for a meaningful RS system");

    size_t slice_len = 0;
    for (size_t i = 0; i < n; i++) slice_len = slice_len > lens[i] ? slice_len : lens[i];
    CHECK(slice_len <= max, "slice_len <= max");
    std::vector<std::vector<uint8_t>> slices(n);
    for (size_t i = 0; i < n; i++) {
        slices[i].assign(buf.begin() + offs[i], buf.begin() + offs[i] + lens[i]);
        slices[i].resize(slice_len, 0); /* zero-pad to common width */
    }
    std::vector<uint8_t> parity(m * slice_len);
    std::vector<const uint8_t*> ptrs(n); /* parity covers ALL data slices */
    for (size_t j = 0; j < n; j++) ptrs[j] = slices[j].data();
    CHECK(sl_parity_encode(ptrs.data(), n, m, slice_len, parity.data()) == SLICEC_OK,
          "pipeline encode");

    /* lose 1 data + 1 parity; everything must still reconstruct */
    std::vector<uint8_t> s0(slice_len, 0xEE), p0(slice_len, 0xEE);
    std::vector<uint8_t*> loss(n + m);
    std::vector<int> lost(n + m, 0);
    for (size_t i = 0; i < n; i++) loss[i] = slices[i].data();
    loss[n] = p0.data();                              /* parity row 0 lost */
    loss[n + 1] = parity.data() + slice_len;          /* parity row 1 present */
    lost[0] = 1;                                      /* data slice 0 lost */
    lost[n] = 1;
    CHECK(sl_parity_reconstruct(loss.data(), lost.data(), n, m, slice_len) == SLICEC_OK,
          "pipeline reconstruct");

    std::vector<uint8_t> out;
    for (size_t i = 0; i < n; i++) out.insert(out.end(), loss[i], loss[i] + lens[i]);
    CHECK(out == buf, "reassembled object byte-identical");
}

int main() {
    CHECK(sl_selftest() == 0, "sl_selftest");
    CHECK(sl_gf_ok() == 1, "gf field");
    test_plan();
    test_rs();
    test_rs_edge();
    test_full_pipeline();
    if (failures == 0) {
        printf("SLICEC TESTS PASSED (%s)\n", sl_version());
        return 0;
    }
    printf("SLICEC TESTS FAILED: %d\n", failures);
    return 1;
}
