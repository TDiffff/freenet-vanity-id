//! N-way parallel BLAKE3 compression using transposed-state SIMD.
//!
//! Each SIMD lane holds one word from a different hash computation.
//! This enables 4-way (SSSE3) or 8-way (AVX2) parallel hashing with
//! sparse message optimization for our specific block layout where
//! only m[0] and m[1] (the 8-byte nonce as two LE u32 words) are non-zero.

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::*;

const IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

#[allow(dead_code)]
const MSG_SCHEDULE: [[usize; 16]; 7] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
    [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
    [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
    [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
    [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
    [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
];

/// 4-way parallel BLAKE3 compression with sparse message optimization (SSSE3).
///
/// `cv0`: the cached chaining value from block 0 (broadcast to all lanes).
/// `m0`, `m1`: SIMD vectors containing nonce word 0 and word 1 per lane.
/// Returns 8 x __m128i: the 8 CV words, each holding 4 lanes.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "ssse3")]
pub unsafe fn compress4_ssse3(
    cv0: &[u32; 8],
    m0: __m128i,
    m1: __m128i,
    block_len: u32,
    flags: u32,
) -> [__m128i; 8] {
    let rot8 = _mm_setr_epi8(1,2,3,0, 5,6,7,4, 9,10,11,8, 13,14,15,12);
    let rot16 = _mm_setr_epi8(2,3,0,1, 6,7,4,5, 10,11,8,9, 14,15,12,13);

    // Initialize state: v[0..8] from cv0 (broadcast), v[8..15] from IV/counters
    let mut v0  = _mm_set1_epi32(cv0[0] as i32);
    let mut v1  = _mm_set1_epi32(cv0[1] as i32);
    let mut v2  = _mm_set1_epi32(cv0[2] as i32);
    let mut v3  = _mm_set1_epi32(cv0[3] as i32);
    let mut v4  = _mm_set1_epi32(cv0[4] as i32);
    let mut v5  = _mm_set1_epi32(cv0[5] as i32);
    let mut v6  = _mm_set1_epi32(cv0[6] as i32);
    let mut v7  = _mm_set1_epi32(cv0[7] as i32);
    let mut v8  = _mm_set1_epi32(IV[0] as i32);
    let mut v9  = _mm_set1_epi32(IV[1] as i32);
    let mut v10 = _mm_set1_epi32(IV[2] as i32);
    let mut v11 = _mm_set1_epi32(IV[3] as i32);
    let mut v12 = _mm_setzero_si128(); // counter lo = 0
    let mut v13 = _mm_setzero_si128(); // counter hi = 0
    let mut v14 = _mm_set1_epi32(block_len as i32);
    let mut v15 = _mm_set1_epi32(flags as i32);

    // Macro: G function first half (uses mx). If mx is zero, skip the mx add.
    // a,b,c,d are variable names (v0..v15).
    macro_rules! g_first_half {
        ($va:ident, $vb:ident, $vc:ident, $vd:ident, mx=$mx:expr) => {
            $va = _mm_add_epi32(_mm_add_epi32($va, $vb), $mx);
            $vd = _mm_shuffle_epi8(_mm_xor_si128($vd, $va), rot16);
            $vc = _mm_add_epi32($vc, $vd);
            $vb = { let t = _mm_xor_si128($vb, $vc); _mm_or_si128(_mm_srli_epi32(t, 12), _mm_slli_epi32(t, 20)) };
        };
        ($va:ident, $vb:ident, $vc:ident, $vd:ident, zero) => {
            $va = _mm_add_epi32($va, $vb);
            $vd = _mm_shuffle_epi8(_mm_xor_si128($vd, $va), rot16);
            $vc = _mm_add_epi32($vc, $vd);
            $vb = { let t = _mm_xor_si128($vb, $vc); _mm_or_si128(_mm_srli_epi32(t, 12), _mm_slli_epi32(t, 20)) };
        };
    }

    macro_rules! g_second_half {
        ($va:ident, $vb:ident, $vc:ident, $vd:ident, my=$my:expr) => {
            $va = _mm_add_epi32(_mm_add_epi32($va, $vb), $my);
            $vd = _mm_shuffle_epi8(_mm_xor_si128($vd, $va), rot8);
            $vc = _mm_add_epi32($vc, $vd);
            $vb = { let t = _mm_xor_si128($vb, $vc); _mm_or_si128(_mm_srli_epi32(t, 7), _mm_slli_epi32(t, 25)) };
        };
        ($va:ident, $vb:ident, $vc:ident, $vd:ident, zero) => {
            $va = _mm_add_epi32($va, $vb);
            $vd = _mm_shuffle_epi8(_mm_xor_si128($vd, $va), rot8);
            $vc = _mm_add_epi32($vc, $vd);
            $vb = { let t = _mm_xor_si128($vb, $vc); _mm_or_si128(_mm_srli_epi32(t, 7), _mm_slli_epi32(t, 25)) };
        };
    }

    // ---- Round 0 ----
    // Col: G0 mx=m0 my=m1, G1 mx=0 my=0, G2 mx=0 my=0, G3 mx=0 my=0
    // Diag: all zero
    // Column step
    g_first_half!(v0, v4, v8,  v12, mx=m0);
    g_first_half!(v1, v5, v9,  v13, zero);
    g_first_half!(v2, v6, v10, v14, zero);
    g_first_half!(v3, v7, v11, v15, zero);
    g_second_half!(v0, v4, v8,  v12, my=m1);
    g_second_half!(v1, v5, v9,  v13, zero);
    g_second_half!(v2, v6, v10, v14, zero);
    g_second_half!(v3, v7, v11, v15, zero);
    // Diagonal step
    g_first_half!(v0, v5, v10, v15, zero);
    g_first_half!(v1, v6, v11, v12, zero);
    g_first_half!(v2, v7, v8,  v13, zero);
    g_first_half!(v3, v4, v9,  v14, zero);
    g_second_half!(v0, v5, v10, v15, zero);
    g_second_half!(v1, v6, v11, v12, zero);
    g_second_half!(v2, v7, v8,  v13, zero);
    g_second_half!(v3, v4, v9,  v14, zero);

    // ---- Round 1 ----
    // Col: G2 my=m0, all others zero
    // Diag: G0 mx=m1, all others zero
    // Column step
    g_first_half!(v0, v4, v8,  v12, zero);
    g_first_half!(v1, v5, v9,  v13, zero);
    g_first_half!(v2, v6, v10, v14, zero);
    g_first_half!(v3, v7, v11, v15, zero);
    g_second_half!(v0, v4, v8,  v12, zero);
    g_second_half!(v1, v5, v9,  v13, zero);
    g_second_half!(v2, v6, v10, v14, my=m0);
    g_second_half!(v3, v7, v11, v15, zero);
    // Diagonal step
    g_first_half!(v0, v5, v10, v15, mx=m1);
    g_first_half!(v1, v6, v11, v12, zero);
    g_first_half!(v2, v7, v8,  v13, zero);
    g_first_half!(v3, v4, v9,  v14, zero);
    g_second_half!(v0, v5, v10, v15, zero);
    g_second_half!(v1, v6, v11, v12, zero);
    g_second_half!(v2, v7, v8,  v13, zero);
    g_second_half!(v3, v4, v9,  v14, zero);

    // ---- Round 2 ----
    // Col: all zero
    // Diag: G1 my=m0, G3 my=m1
    // Column step
    g_first_half!(v0, v4, v8,  v12, zero);
    g_first_half!(v1, v5, v9,  v13, zero);
    g_first_half!(v2, v6, v10, v14, zero);
    g_first_half!(v3, v7, v11, v15, zero);
    g_second_half!(v0, v4, v8,  v12, zero);
    g_second_half!(v1, v5, v9,  v13, zero);
    g_second_half!(v2, v6, v10, v14, zero);
    g_second_half!(v3, v7, v11, v15, zero);
    // Diagonal step
    g_first_half!(v0, v5, v10, v15, zero);
    g_first_half!(v1, v6, v11, v12, zero);
    g_first_half!(v2, v7, v8,  v13, zero);
    g_first_half!(v3, v4, v9,  v14, zero);
    g_second_half!(v0, v5, v10, v15, zero);
    g_second_half!(v1, v6, v11, v12, my=m0);
    g_second_half!(v2, v7, v8,  v13, zero);
    g_second_half!(v3, v4, v9,  v14, my=m1);

    // ---- Round 3 ----
    // Col: all zero
    // Diag: G3 mx=m1, G0 my=m0
    // Column step
    g_first_half!(v0, v4, v8,  v12, zero);
    g_first_half!(v1, v5, v9,  v13, zero);
    g_first_half!(v2, v6, v10, v14, zero);
    g_first_half!(v3, v7, v11, v15, zero);
    g_second_half!(v0, v4, v8,  v12, zero);
    g_second_half!(v1, v5, v9,  v13, zero);
    g_second_half!(v2, v6, v10, v14, zero);
    g_second_half!(v3, v7, v11, v15, zero);
    // Diagonal step
    g_first_half!(v0, v5, v10, v15, zero);
    g_first_half!(v1, v6, v11, v12, zero);
    g_first_half!(v2, v7, v8,  v13, zero);
    g_first_half!(v3, v4, v9,  v14, mx=m1);
    g_second_half!(v0, v5, v10, v15, my=m0);
    g_second_half!(v1, v6, v11, v12, zero);
    g_second_half!(v2, v7, v8,  v13, zero);
    g_second_half!(v3, v4, v9,  v14, zero);

    // ---- Round 4 ----
    // Col: all zero
    // Diag: G2 mx=m0 my=m1
    // Column step
    g_first_half!(v0, v4, v8,  v12, zero);
    g_first_half!(v1, v5, v9,  v13, zero);
    g_first_half!(v2, v6, v10, v14, zero);
    g_first_half!(v3, v7, v11, v15, zero);
    g_second_half!(v0, v4, v8,  v12, zero);
    g_second_half!(v1, v5, v9,  v13, zero);
    g_second_half!(v2, v6, v10, v14, zero);
    g_second_half!(v3, v7, v11, v15, zero);
    // Diagonal step
    g_first_half!(v0, v5, v10, v15, zero);
    g_first_half!(v1, v6, v11, v12, zero);
    g_first_half!(v2, v7, v8,  v13, mx=m0);
    g_first_half!(v3, v4, v9,  v14, zero);
    g_second_half!(v0, v5, v10, v15, zero);
    g_second_half!(v1, v6, v11, v12, zero);
    g_second_half!(v2, v7, v8,  v13, my=m1);
    g_second_half!(v3, v4, v9,  v14, zero);

    // ---- Round 5 ----
    // Col: G3 my=m1
    // Diag: G1 mx=m0
    // Column step
    g_first_half!(v0, v4, v8,  v12, zero);
    g_first_half!(v1, v5, v9,  v13, zero);
    g_first_half!(v2, v6, v10, v14, zero);
    g_first_half!(v3, v7, v11, v15, zero);
    g_second_half!(v0, v4, v8,  v12, zero);
    g_second_half!(v1, v5, v9,  v13, zero);
    g_second_half!(v2, v6, v10, v14, zero);
    g_second_half!(v3, v7, v11, v15, my=m1);
    // Diagonal step
    g_first_half!(v0, v5, v10, v15, zero);
    g_first_half!(v1, v6, v11, v12, mx=m0);
    g_first_half!(v2, v7, v8,  v13, zero);
    g_first_half!(v3, v4, v9,  v14, zero);
    g_second_half!(v0, v5, v10, v15, zero);
    g_second_half!(v1, v6, v11, v12, zero);
    g_second_half!(v2, v7, v8,  v13, zero);
    g_second_half!(v3, v4, v9,  v14, zero);

    // ---- Round 6 ----
    // Col: G1 my=m0, G2 mx=m1
    // Diag: all zero
    // Column step
    g_first_half!(v0, v4, v8,  v12, zero);
    g_first_half!(v1, v5, v9,  v13, zero);
    g_first_half!(v2, v6, v10, v14, mx=m1);
    g_first_half!(v3, v7, v11, v15, zero);
    g_second_half!(v0, v4, v8,  v12, zero);
    g_second_half!(v1, v5, v9,  v13, my=m0);
    g_second_half!(v2, v6, v10, v14, zero);
    g_second_half!(v3, v7, v11, v15, zero);
    // Diagonal step
    g_first_half!(v0, v5, v10, v15, zero);
    g_first_half!(v1, v6, v11, v12, zero);
    g_first_half!(v2, v7, v8,  v13, zero);
    g_first_half!(v3, v4, v9,  v14, zero);
    g_second_half!(v0, v5, v10, v15, zero);
    g_second_half!(v1, v6, v11, v12, zero);
    g_second_half!(v2, v7, v8,  v13, zero);
    g_second_half!(v3, v4, v9,  v14, zero);

    // Finalize: out[i] = v[i] ^ v[i+8]
    [
        _mm_xor_si128(v0, v8),
        _mm_xor_si128(v1, v9),
        _mm_xor_si128(v2, v10),
        _mm_xor_si128(v3, v11),
        _mm_xor_si128(v4, v12),
        _mm_xor_si128(v5, v13),
        _mm_xor_si128(v6, v14),
        _mm_xor_si128(v7, v15),
    ]
}

/// 8-way parallel BLAKE3 compression with sparse message optimization (AVX2).
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub unsafe fn compress8_avx2(
    cv0: &[u32; 8],
    m0: __m256i,
    m1: __m256i,
    block_len: u32,
    flags: u32,
) -> [__m256i; 8] {
    let rot8 = _mm256_setr_epi8(
        1,2,3,0, 5,6,7,4, 9,10,11,8, 13,14,15,12,
        1,2,3,0, 5,6,7,4, 9,10,11,8, 13,14,15,12,
    );
    let rot16 = _mm256_setr_epi8(
        2,3,0,1, 6,7,4,5, 10,11,8,9, 14,15,12,13,
        2,3,0,1, 6,7,4,5, 10,11,8,9, 14,15,12,13,
    );

    let mut v0  = _mm256_set1_epi32(cv0[0] as i32);
    let mut v1  = _mm256_set1_epi32(cv0[1] as i32);
    let mut v2  = _mm256_set1_epi32(cv0[2] as i32);
    let mut v3  = _mm256_set1_epi32(cv0[3] as i32);
    let mut v4  = _mm256_set1_epi32(cv0[4] as i32);
    let mut v5  = _mm256_set1_epi32(cv0[5] as i32);
    let mut v6  = _mm256_set1_epi32(cv0[6] as i32);
    let mut v7  = _mm256_set1_epi32(cv0[7] as i32);
    let mut v8  = _mm256_set1_epi32(IV[0] as i32);
    let mut v9  = _mm256_set1_epi32(IV[1] as i32);
    let mut v10 = _mm256_set1_epi32(IV[2] as i32);
    let mut v11 = _mm256_set1_epi32(IV[3] as i32);
    let mut v12 = _mm256_setzero_si256();
    let mut v13 = _mm256_setzero_si256();
    let mut v14 = _mm256_set1_epi32(block_len as i32);
    let mut v15 = _mm256_set1_epi32(flags as i32);

    macro_rules! g_first_half {
        ($va:ident, $vb:ident, $vc:ident, $vd:ident, mx=$mx:expr) => {
            $va = _mm256_add_epi32(_mm256_add_epi32($va, $vb), $mx);
            $vd = _mm256_shuffle_epi8(_mm256_xor_si256($vd, $va), rot16);
            $vc = _mm256_add_epi32($vc, $vd);
            $vb = { let t = _mm256_xor_si256($vb, $vc); _mm256_or_si256(_mm256_srli_epi32(t, 12), _mm256_slli_epi32(t, 20)) };
        };
        ($va:ident, $vb:ident, $vc:ident, $vd:ident, zero) => {
            $va = _mm256_add_epi32($va, $vb);
            $vd = _mm256_shuffle_epi8(_mm256_xor_si256($vd, $va), rot16);
            $vc = _mm256_add_epi32($vc, $vd);
            $vb = { let t = _mm256_xor_si256($vb, $vc); _mm256_or_si256(_mm256_srli_epi32(t, 12), _mm256_slli_epi32(t, 20)) };
        };
    }

    macro_rules! g_second_half {
        ($va:ident, $vb:ident, $vc:ident, $vd:ident, my=$my:expr) => {
            $va = _mm256_add_epi32(_mm256_add_epi32($va, $vb), $my);
            $vd = _mm256_shuffle_epi8(_mm256_xor_si256($vd, $va), rot8);
            $vc = _mm256_add_epi32($vc, $vd);
            $vb = { let t = _mm256_xor_si256($vb, $vc); _mm256_or_si256(_mm256_srli_epi32(t, 7), _mm256_slli_epi32(t, 25)) };
        };
        ($va:ident, $vb:ident, $vc:ident, $vd:ident, zero) => {
            $va = _mm256_add_epi32($va, $vb);
            $vd = _mm256_shuffle_epi8(_mm256_xor_si256($vd, $va), rot8);
            $vc = _mm256_add_epi32($vc, $vd);
            $vb = { let t = _mm256_xor_si256($vb, $vc); _mm256_or_si256(_mm256_srli_epi32(t, 7), _mm256_slli_epi32(t, 25)) };
        };
    }

    // ---- Round 0 ----
    // Col: G0 mx=m0 my=m1
    g_first_half!(v0, v4, v8,  v12, mx=m0);
    g_first_half!(v1, v5, v9,  v13, zero);
    g_first_half!(v2, v6, v10, v14, zero);
    g_first_half!(v3, v7, v11, v15, zero);
    g_second_half!(v0, v4, v8,  v12, my=m1);
    g_second_half!(v1, v5, v9,  v13, zero);
    g_second_half!(v2, v6, v10, v14, zero);
    g_second_half!(v3, v7, v11, v15, zero);
    // Diagonal step: all zero
    g_first_half!(v0, v5, v10, v15, zero);
    g_first_half!(v1, v6, v11, v12, zero);
    g_first_half!(v2, v7, v8,  v13, zero);
    g_first_half!(v3, v4, v9,  v14, zero);
    g_second_half!(v0, v5, v10, v15, zero);
    g_second_half!(v1, v6, v11, v12, zero);
    g_second_half!(v2, v7, v8,  v13, zero);
    g_second_half!(v3, v4, v9,  v14, zero);

    // ---- Round 1 ----
    // Col: G2 my=m0
    // Diag: G0 mx=m1
    g_first_half!(v0, v4, v8,  v12, zero);
    g_first_half!(v1, v5, v9,  v13, zero);
    g_first_half!(v2, v6, v10, v14, zero);
    g_first_half!(v3, v7, v11, v15, zero);
    g_second_half!(v0, v4, v8,  v12, zero);
    g_second_half!(v1, v5, v9,  v13, zero);
    g_second_half!(v2, v6, v10, v14, my=m0);
    g_second_half!(v3, v7, v11, v15, zero);
    g_first_half!(v0, v5, v10, v15, mx=m1);
    g_first_half!(v1, v6, v11, v12, zero);
    g_first_half!(v2, v7, v8,  v13, zero);
    g_first_half!(v3, v4, v9,  v14, zero);
    g_second_half!(v0, v5, v10, v15, zero);
    g_second_half!(v1, v6, v11, v12, zero);
    g_second_half!(v2, v7, v8,  v13, zero);
    g_second_half!(v3, v4, v9,  v14, zero);

    // ---- Round 2 ----
    // Col: all zero
    // Diag: G1 my=m0, G3 my=m1
    g_first_half!(v0, v4, v8,  v12, zero);
    g_first_half!(v1, v5, v9,  v13, zero);
    g_first_half!(v2, v6, v10, v14, zero);
    g_first_half!(v3, v7, v11, v15, zero);
    g_second_half!(v0, v4, v8,  v12, zero);
    g_second_half!(v1, v5, v9,  v13, zero);
    g_second_half!(v2, v6, v10, v14, zero);
    g_second_half!(v3, v7, v11, v15, zero);
    g_first_half!(v0, v5, v10, v15, zero);
    g_first_half!(v1, v6, v11, v12, zero);
    g_first_half!(v2, v7, v8,  v13, zero);
    g_first_half!(v3, v4, v9,  v14, zero);
    g_second_half!(v0, v5, v10, v15, zero);
    g_second_half!(v1, v6, v11, v12, my=m0);
    g_second_half!(v2, v7, v8,  v13, zero);
    g_second_half!(v3, v4, v9,  v14, my=m1);

    // ---- Round 3 ----
    // Col: all zero
    // Diag: G3 mx=m1, G0 my=m0
    g_first_half!(v0, v4, v8,  v12, zero);
    g_first_half!(v1, v5, v9,  v13, zero);
    g_first_half!(v2, v6, v10, v14, zero);
    g_first_half!(v3, v7, v11, v15, zero);
    g_second_half!(v0, v4, v8,  v12, zero);
    g_second_half!(v1, v5, v9,  v13, zero);
    g_second_half!(v2, v6, v10, v14, zero);
    g_second_half!(v3, v7, v11, v15, zero);
    g_first_half!(v0, v5, v10, v15, zero);
    g_first_half!(v1, v6, v11, v12, zero);
    g_first_half!(v2, v7, v8,  v13, zero);
    g_first_half!(v3, v4, v9,  v14, mx=m1);
    g_second_half!(v0, v5, v10, v15, my=m0);
    g_second_half!(v1, v6, v11, v12, zero);
    g_second_half!(v2, v7, v8,  v13, zero);
    g_second_half!(v3, v4, v9,  v14, zero);

    // ---- Round 4 ----
    // Col: all zero
    // Diag: G2 mx=m0 my=m1
    g_first_half!(v0, v4, v8,  v12, zero);
    g_first_half!(v1, v5, v9,  v13, zero);
    g_first_half!(v2, v6, v10, v14, zero);
    g_first_half!(v3, v7, v11, v15, zero);
    g_second_half!(v0, v4, v8,  v12, zero);
    g_second_half!(v1, v5, v9,  v13, zero);
    g_second_half!(v2, v6, v10, v14, zero);
    g_second_half!(v3, v7, v11, v15, zero);
    g_first_half!(v0, v5, v10, v15, zero);
    g_first_half!(v1, v6, v11, v12, zero);
    g_first_half!(v2, v7, v8,  v13, mx=m0);
    g_first_half!(v3, v4, v9,  v14, zero);
    g_second_half!(v0, v5, v10, v15, zero);
    g_second_half!(v1, v6, v11, v12, zero);
    g_second_half!(v2, v7, v8,  v13, my=m1);
    g_second_half!(v3, v4, v9,  v14, zero);

    // ---- Round 5 ----
    // Col: G3 my=m1
    // Diag: G1 mx=m0
    g_first_half!(v0, v4, v8,  v12, zero);
    g_first_half!(v1, v5, v9,  v13, zero);
    g_first_half!(v2, v6, v10, v14, zero);
    g_first_half!(v3, v7, v11, v15, zero);
    g_second_half!(v0, v4, v8,  v12, zero);
    g_second_half!(v1, v5, v9,  v13, zero);
    g_second_half!(v2, v6, v10, v14, zero);
    g_second_half!(v3, v7, v11, v15, my=m1);
    g_first_half!(v0, v5, v10, v15, zero);
    g_first_half!(v1, v6, v11, v12, mx=m0);
    g_first_half!(v2, v7, v8,  v13, zero);
    g_first_half!(v3, v4, v9,  v14, zero);
    g_second_half!(v0, v5, v10, v15, zero);
    g_second_half!(v1, v6, v11, v12, zero);
    g_second_half!(v2, v7, v8,  v13, zero);
    g_second_half!(v3, v4, v9,  v14, zero);

    // ---- Round 6 ----
    // Col: G1 my=m0, G2 mx=m1
    // Diag: all zero
    g_first_half!(v0, v4, v8,  v12, zero);
    g_first_half!(v1, v5, v9,  v13, zero);
    g_first_half!(v2, v6, v10, v14, mx=m1);
    g_first_half!(v3, v7, v11, v15, zero);
    g_second_half!(v0, v4, v8,  v12, zero);
    g_second_half!(v1, v5, v9,  v13, my=m0);
    g_second_half!(v2, v6, v10, v14, zero);
    g_second_half!(v3, v7, v11, v15, zero);
    g_first_half!(v0, v5, v10, v15, zero);
    g_first_half!(v1, v6, v11, v12, zero);
    g_first_half!(v2, v7, v8,  v13, zero);
    g_first_half!(v3, v4, v9,  v14, zero);
    g_second_half!(v0, v5, v10, v15, zero);
    g_second_half!(v1, v6, v11, v12, zero);
    g_second_half!(v2, v7, v8,  v13, zero);
    g_second_half!(v3, v4, v9,  v14, zero);

    // Finalize
    [
        _mm256_xor_si256(v0, v8),
        _mm256_xor_si256(v1, v9),
        _mm256_xor_si256(v2, v10),
        _mm256_xor_si256(v3, v11),
        _mm256_xor_si256(v4, v12),
        _mm256_xor_si256(v5, v13),
        _mm256_xor_si256(v6, v14),
        _mm256_xor_si256(v7, v15),
    ]
}

/// Extract the first 8 bytes of each lane's hash as big-endian u64 (4-way SSSE3).
///
/// cv[0] holds word 0 of all 4 hashes, cv[1] holds word 1.
/// For lane i: u64 = swap_bytes(cv[0].lane[i]) << 32 | swap_bytes(cv[1].lane[i])
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "ssse3")]
pub unsafe fn extract_u64s_4(cv: &[__m128i; 8]) -> [u64; 4] {
    let mut w0s = [0u32; 4];
    let mut w1s = [0u32; 4];
    unsafe {
        _mm_storeu_si128(w0s.as_mut_ptr() as *mut __m128i, cv[0]);
        _mm_storeu_si128(w1s.as_mut_ptr() as *mut __m128i, cv[1]);
    }
    let mut out = [0u64; 4];
    for i in 0..4 {
        out[i] = (w0s[i].swap_bytes() as u64) << 32 | w1s[i].swap_bytes() as u64;
    }
    out
}

/// Extract the first 8 bytes of each lane's hash as big-endian u64 (8-way AVX2).
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub unsafe fn extract_u64s_8(cv: &[__m256i; 8]) -> [u64; 8] {
    let mut w0s = [0u32; 8];
    let mut w1s = [0u32; 8];
    unsafe {
        _mm256_storeu_si256(w0s.as_mut_ptr() as *mut __m256i, cv[0]);
        _mm256_storeu_si256(w1s.as_mut_ptr() as *mut __m256i, cv[1]);
    }
    let mut out = [0u64; 8];
    for i in 0..8 {
        out[i] = (w0s[i].swap_bytes() as u64) << 32 | w1s[i].swap_bytes() as u64;
    }
    out
}

/// Extract the full 32-byte hash for one lane from a 4-way result.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "ssse3")]
pub unsafe fn extract_hash_4(cv: &[__m128i; 8], lane: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..8 {
        let mut words = [0u32; 4];
        unsafe { _mm_storeu_si128(words.as_mut_ptr() as *mut __m128i, cv[i]) };
        let bytes = words[lane].to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&bytes);
    }
    out
}

/// Extract the full 32-byte hash for one lane from an 8-way result.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub unsafe fn extract_hash_8(cv: &[__m256i; 8], lane: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..8 {
        let mut words = [0u32; 8];
        unsafe { _mm256_storeu_si256(words.as_mut_ptr() as *mut __m256i, cv[i]) };
        let bytes = words[lane].to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&bytes);
    }
    out
}
