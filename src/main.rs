use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Instant,
};

use clap::Parser;

mod nway;

/// Generate vanity Freenet contract IDs by grinding a nonce appended to contract parameters.
///
/// The contract ID is: base58(BLAKE3(BLAKE3(wasm_code) || parameters || nonce_bytes))
/// This tool finds a nonce such that the resulting ID starts with the desired prefix.
#[derive(Parser)]
#[command(name = "freenet-vanity-id")]
struct Args {
    /// Path to the contract WASM file
    #[arg(short = 'c', long)]
    code: PathBuf,

    /// Path to the parameters file (e.g. 32-byte Ed25519 pubkey)
    #[arg(short = 'p', long)]
    params: PathBuf,

    /// Desired base58 prefix for the contract ID (case-sensitive)
    #[arg(short = 'x', long)]
    prefix: String,

    /// Number of threads (defaults to all available cores)
    #[arg(short = 't', long)]
    threads: Option<usize>,

    /// Write the nonce-extended parameters to this file on success
    #[arg(short = 'o', long)]
    output: Option<PathBuf>,
}

/// Minimal BLAKE3 compression for midstate caching.
///
/// The full blake3 crate's `Hasher` is 1920 bytes — far too expensive to allocate
/// per hash or clone per iteration. This module exposes only the raw compression
/// function so we can cache the chaining value from block 0 (the fixed prefix)
/// and recompute only block 1 (the nonce) per trial.
mod b3 {
    pub const IV: [u32; 8] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
    ];

    pub const CHUNK_START: u32 = 1;
    pub const CHUNK_END: u32 = 2;
    pub const ROOT: u32 = 8;

    /// Pre-computed message schedules for 7 rounds (applying the BLAKE3 permutation).
    const MSG_SCHEDULE: [[usize; 16]; 7] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
        [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
        [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
        [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
        [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
        [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
    ];

    #[inline(always)]
    fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(mx);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(12);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(my);
        v[d] = (v[d] ^ v[a]).rotate_right(8);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(7);
    }

    /// Portable BLAKE3 compression (fallback).
    #[inline(always)]
    pub fn compress_portable(
        cv: &[u32; 8],
        block_words: &[u32; 16],
        counter: u64,
        block_len: u32,
        flags: u32,
    ) -> [u32; 8] {
        let mut v = [
            cv[0], cv[1], cv[2], cv[3],
            cv[4], cv[5], cv[6], cv[7],
            IV[0], IV[1], IV[2], IV[3],
            counter as u32, (counter >> 32) as u32,
            block_len, flags,
        ];

        for s in &MSG_SCHEDULE {
            g(&mut v, 0, 4, 8,  12, block_words[s[0]],  block_words[s[1]]);
            g(&mut v, 1, 5, 9,  13, block_words[s[2]],  block_words[s[3]]);
            g(&mut v, 2, 6, 10, 14, block_words[s[4]],  block_words[s[5]]);
            g(&mut v, 3, 7, 11, 15, block_words[s[6]],  block_words[s[7]]);
            g(&mut v, 0, 5, 10, 15, block_words[s[8]],  block_words[s[9]]);
            g(&mut v, 1, 6, 11, 12, block_words[s[10]], block_words[s[11]]);
            g(&mut v, 2, 7, 8,  13, block_words[s[12]], block_words[s[13]]);
            g(&mut v, 3, 4, 9,  14, block_words[s[14]], block_words[s[15]]);
        }

        [
            v[0] ^ v[8],  v[1] ^ v[9],  v[2] ^ v[10], v[3] ^ v[11],
            v[4] ^ v[12], v[5] ^ v[13], v[6] ^ v[14], v[7] ^ v[15],
        ]
    }

    /// SSSE3 BLAKE3 compression using 128-bit SIMD.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "ssse3")]
    pub unsafe fn compress_ssse3(
        cv: &[u32; 8],
        block_words: &[u32; 16],
        counter: u64,
        block_len: u32,
        flags: u32,
    ) -> [u32; 8] {
        use std::arch::x86_64::*;
        unsafe {

        let rot8 = _mm_setr_epi8(1,2,3,0, 5,6,7,4, 9,10,11,8, 13,14,15,12);
        let rot16 = _mm_setr_epi8(2,3,0,1, 6,7,4,5, 10,11,8,9, 14,15,12,13);

        let mut r0 = _mm_loadu_si128(cv.as_ptr() as *const __m128i);
        let mut r1 = _mm_loadu_si128(cv.as_ptr().add(4) as *const __m128i);
        let mut r2 = _mm_loadu_si128(IV.as_ptr() as *const __m128i);
        let mut r3 = _mm_setr_epi32(
            counter as i32,
            (counter >> 32) as i32,
            block_len as i32,
            flags as i32,
        );

        let bw = block_words;

        macro_rules! round {
            ($s:expr) => {
                // Column round
                let mx = _mm_setr_epi32(bw[$s[0]] as i32, bw[$s[2]] as i32, bw[$s[4]] as i32, bw[$s[6]] as i32);
                let my = _mm_setr_epi32(bw[$s[1]] as i32, bw[$s[3]] as i32, bw[$s[5]] as i32, bw[$s[7]] as i32);
                r0 = _mm_add_epi32(_mm_add_epi32(r0, r1), mx);
                r3 = _mm_shuffle_epi8(_mm_xor_si128(r3, r0), rot16);
                r2 = _mm_add_epi32(r2, r3);
                r1 = { let t = _mm_xor_si128(r1, r2); _mm_or_si128(_mm_srli_epi32(t, 12), _mm_slli_epi32(t, 20)) };
                r0 = _mm_add_epi32(_mm_add_epi32(r0, r1), my);
                r3 = _mm_shuffle_epi8(_mm_xor_si128(r3, r0), rot8);
                r2 = _mm_add_epi32(r2, r3);
                r1 = { let t = _mm_xor_si128(r1, r2); _mm_or_si128(_mm_srli_epi32(t, 7), _mm_slli_epi32(t, 25)) };

                // Diagonalize
                r1 = _mm_shuffle_epi32(r1, 0b_00_11_10_01);
                r2 = _mm_shuffle_epi32(r2, 0b_01_00_11_10);
                r3 = _mm_shuffle_epi32(r3, 0b_10_01_00_11);

                // Diagonal round
                let mx = _mm_setr_epi32(bw[$s[8]] as i32, bw[$s[10]] as i32, bw[$s[12]] as i32, bw[$s[14]] as i32);
                let my = _mm_setr_epi32(bw[$s[9]] as i32, bw[$s[11]] as i32, bw[$s[13]] as i32, bw[$s[15]] as i32);
                r0 = _mm_add_epi32(_mm_add_epi32(r0, r1), mx);
                r3 = _mm_shuffle_epi8(_mm_xor_si128(r3, r0), rot16);
                r2 = _mm_add_epi32(r2, r3);
                r1 = { let t = _mm_xor_si128(r1, r2); _mm_or_si128(_mm_srli_epi32(t, 12), _mm_slli_epi32(t, 20)) };
                r0 = _mm_add_epi32(_mm_add_epi32(r0, r1), my);
                r3 = _mm_shuffle_epi8(_mm_xor_si128(r3, r0), rot8);
                r2 = _mm_add_epi32(r2, r3);
                r1 = { let t = _mm_xor_si128(r1, r2); _mm_or_si128(_mm_srli_epi32(t, 7), _mm_slli_epi32(t, 25)) };

                // Undiagonalize
                r1 = _mm_shuffle_epi32(r1, 0b_10_01_00_11);
                r2 = _mm_shuffle_epi32(r2, 0b_01_00_11_10);
                r3 = _mm_shuffle_epi32(r3, 0b_00_11_10_01);
            };
        }

        round!(MSG_SCHEDULE[0]);
        round!(MSG_SCHEDULE[1]);
        round!(MSG_SCHEDULE[2]);
        round!(MSG_SCHEDULE[3]);
        round!(MSG_SCHEDULE[4]);
        round!(MSG_SCHEDULE[5]);
        round!(MSG_SCHEDULE[6]);

        r0 = _mm_xor_si128(r0, r2);
        r1 = _mm_xor_si128(r1, r3);

        let mut out = [0u32; 8];
        _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, r0);
        _mm_storeu_si128(out.as_mut_ptr().add(4) as *mut __m128i, r1);
        out
        } // unsafe
    }

    /// Dispatch to the fastest available compression.
    #[inline(always)]
    pub fn compress(
        cv: &[u32; 8],
        block_words: &[u32; 16],
        counter: u64,
        block_len: u32,
        flags: u32,
    ) -> [u32; 8] {
        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("ssse3") {
                return unsafe { compress_ssse3(cv, block_words, counter, block_len, flags) };
            }
        }
        compress_portable(cv, block_words, counter, block_len, flags)
    }

    /// Convert 64 bytes to 16 little-endian u32 words.
    #[inline(always)]
    pub fn words_from_bytes(block: &[u8; 64]) -> [u32; 16] {
        let mut w = [0u32; 16];
        for i in 0..16 {
            w[i] = u32::from_le_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        w
    }

    /// Convert 8 chaining-value words to 32 hash bytes (little-endian).
    #[inline(always)]
    pub fn cv_to_bytes(cv: &[u32; 8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..8 {
            let b = cv[i].to_le_bytes();
            out[i * 4] = b[0];
            out[i * 4 + 1] = b[1];
            out[i * 4 + 2] = b[2];
            out[i * 4 + 3] = b[3];
        }
        out
    }

    /// First 8 hash bytes as a big-endian u64 (for fast range check).
    #[inline(always)]
    pub fn cv_to_u64_be(cv: &[u32; 8]) -> u64 {
        (cv[0].swap_bytes() as u64) << 32 | cv[1].swap_bytes() as u64
    }
}

/// Precompute the 32-byte [low, high] range for hash values whose base58 encoding
/// starts with the given prefix. This lets us check candidates with a fast byte
/// comparison instead of doing full base58 encoding on every hash.
fn compute_byte_range(prefix: &str) -> ([u8; 32], [u8; 32]) {
    // A 32-byte BLAKE3 hash encodes to 43 or 44 base58 characters.
    // Try both lengths — typically only one produces a valid ≤32-byte range.
    for total_len in [43usize, 44] {
        if prefix.len() > total_len {
            continue;
        }
        let pad = total_len - prefix.len();
        // '1' = lowest base58 digit (value 0), 'z' = highest (value 57)
        let low_str: String = format!("{}{}", prefix, "1".repeat(pad));
        let high_str: String = format!("{}{}", prefix, "z".repeat(pad));

        let low_vec = bs58::decode(&low_str)
            .with_alphabet(bs58::Alphabet::BITCOIN)
            .into_vec();
        let high_vec = bs58::decode(&high_str)
            .with_alphabet(bs58::Alphabet::BITCOIN)
            .into_vec();

        if let (Ok(low_vec), Ok(high_vec)) = (low_vec, high_vec) {
            if low_vec.len() <= 32 && high_vec.len() <= 32 {
                let mut low = [0u8; 32];
                let mut high = [0u8; 32];
                // Right-align (big-endian)
                low[32 - low_vec.len()..].copy_from_slice(&low_vec);
                high[32 - high_vec.len()..].copy_from_slice(&high_vec);

                if low <= high {
                    return (low, high);
                }
            }
        }
    }
    eprintln!("Error: prefix \"{}\" cannot appear in a 32-byte base58 encoding", prefix);
    eprintln!("This happens when the prefix implies a value larger than 2^256.");
    eprintln!("Try a prefix starting with a lower base58 character (1-H for 44-char, any for 43-char).");
    std::process::exit(1);
}

fn format_eta(remaining_secs: f64) -> String {
    if remaining_secs < 60.0 {
        format!("{:.0}s", remaining_secs)
    } else if remaining_secs < 3600.0 {
        format!("{:.1}m", remaining_secs / 60.0)
    } else if remaining_secs < 86400.0 {
        format!("{:.1}h", remaining_secs / 3600.0)
    } else {
        format!("{:.1}d", remaining_secs / 86400.0)
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn search_avx2_midstate(
    cv0: &[u32; 8],
    nonce_start: u64,
    low: &[u8; 32],
    high: &[u8; 32],
    low_u64: u64,
    high_u64: u64,
    prefix: &str,
    found: &AtomicBool,
    counter: &AtomicU64,
    winner: &AtomicU64,
    start: &Instant,
    thread_id: usize,
    expected_attempts: f64,
) {
    use std::arch::x86_64::*;
    unsafe {
    let mut nonce = nonce_start;
    loop {
        if (nonce - nonce_start) & 0x1FF8 == 0 && found.load(Ordering::Relaxed) {
            return;
        }

        let m0 = _mm256_setr_epi32(
            nonce as u32 as i32,
            (nonce + 1) as u32 as i32,
            (nonce + 2) as u32 as i32,
            (nonce + 3) as u32 as i32,
            (nonce + 4) as u32 as i32,
            (nonce + 5) as u32 as i32,
            (nonce + 6) as u32 as i32,
            (nonce + 7) as u32 as i32,
        );
        let m1 = _mm256_set1_epi32((nonce >> 32) as u32 as i32);

        let cv = nway::compress8_avx2(cv0, m0, m1, 8, b3::CHUNK_END | b3::ROOT);
        let u64s = nway::extract_u64s_8(&cv);

        for i in 0..8u64 {
            if u64s[i as usize] >= low_u64 && u64s[i as usize] <= high_u64 {
                let hash_bytes = nway::extract_hash_8(&cv, i as usize);
                if hash_bytes >= *low && hash_bytes <= *high {
                    let id_str = bs58::encode(&hash_bytes)
                        .with_alphabet(bs58::Alphabet::BITCOIN)
                        .into_string();
                    if id_str.starts_with(prefix) {
                        let n = nonce + i;
                        winner.store(n, Ordering::Relaxed);
                        found.store(true, Ordering::Relaxed);
                        let elapsed = start.elapsed();
                        let total = counter.load(Ordering::Relaxed) + (n - nonce_start);
                        let rate = total as f64 / elapsed.as_secs_f64();
                        println!("Found!");
                        println!("  Contract ID: {}", id_str);
                        println!("  Nonce:       {} (0x{:016x})", n, n);
                        println!("  Nonce bytes: {:?}", n.to_le_bytes());
                        println!("  Time:        {:.2?}", elapsed);
                        println!("  Attempts:    {}", total);
                        println!("  Rate:        {:.1}M hashes/sec", rate / 1_000_000.0);
                        return;
                    }
                }
            }
        }

        nonce += 8;

        if (nonce - nonce_start) & 0xFF_FFF8 == 0 {
            counter.fetch_add(0x100_0000, Ordering::Relaxed);
            if thread_id == 0 {
                let total = counter.load(Ordering::Relaxed);
                if total > 0 {
                    let elapsed = start.elapsed().as_secs_f64();
                    let rate = total as f64 / elapsed;
                    let remaining = (expected_attempts - total as f64) / rate;
                    let eta = if remaining > 0.0 { format_eta(remaining) } else { "soon".into() };
                    eprint!("\r  {:.0}M attempts, {:.1}M/sec, {:.1}s elapsed, ETA ~{}    ",
                        total as f64 / 1_000_000.0, rate / 1_000_000.0, elapsed, eta);
                }
            }
        }
    }
    } // unsafe
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "ssse3")]
unsafe fn search_ssse3_midstate(
    cv0: &[u32; 8],
    nonce_start: u64,
    low: &[u8; 32],
    high: &[u8; 32],
    low_u64: u64,
    high_u64: u64,
    prefix: &str,
    found: &AtomicBool,
    counter: &AtomicU64,
    winner: &AtomicU64,
    start: &Instant,
    thread_id: usize,
    expected_attempts: f64,
) {
    use std::arch::x86_64::*;
    unsafe {
    let mut nonce = nonce_start;
    loop {
        if (nonce - nonce_start) & 0xFFC == 0 && found.load(Ordering::Relaxed) {
            return;
        }

        let m0 = _mm_setr_epi32(
            nonce as u32 as i32,
            (nonce + 1) as u32 as i32,
            (nonce + 2) as u32 as i32,
            (nonce + 3) as u32 as i32,
        );
        let m1 = _mm_set1_epi32((nonce >> 32) as u32 as i32);

        let cv = nway::compress4_ssse3(cv0, m0, m1, 8, b3::CHUNK_END | b3::ROOT);
        let u64s = nway::extract_u64s_4(&cv);

        for i in 0..4u64 {
            if u64s[i as usize] >= low_u64 && u64s[i as usize] <= high_u64 {
                let hash_bytes = nway::extract_hash_4(&cv, i as usize);
                if hash_bytes >= *low && hash_bytes <= *high {
                    let id_str = bs58::encode(&hash_bytes)
                        .with_alphabet(bs58::Alphabet::BITCOIN)
                        .into_string();
                    if id_str.starts_with(prefix) {
                        let n = nonce + i;
                        winner.store(n, Ordering::Relaxed);
                        found.store(true, Ordering::Relaxed);
                        let elapsed = start.elapsed();
                        let total = counter.load(Ordering::Relaxed) + (n - nonce_start);
                        let rate = total as f64 / elapsed.as_secs_f64();
                        println!("Found!");
                        println!("  Contract ID: {}", id_str);
                        println!("  Nonce:       {} (0x{:016x})", n, n);
                        println!("  Nonce bytes: {:?}", n.to_le_bytes());
                        println!("  Time:        {:.2?}", elapsed);
                        println!("  Attempts:    {}", total);
                        println!("  Rate:        {:.1}M hashes/sec", rate / 1_000_000.0);
                        return;
                    }
                }
            }
        }

        nonce += 4;

        if (nonce - nonce_start) & 0xFF_FFFC == 0 {
            counter.fetch_add(0x100_0000, Ordering::Relaxed);
            if thread_id == 0 {
                let total = counter.load(Ordering::Relaxed);
                if total > 0 {
                    let elapsed = start.elapsed().as_secs_f64();
                    let rate = total as f64 / elapsed;
                    let remaining = (expected_attempts - total as f64) / rate;
                    let eta = if remaining > 0.0 { format_eta(remaining) } else { "soon".into() };
                    eprint!("\r  {:.0}M attempts, {:.1}M/sec, {:.1}s elapsed, ETA ~{}    ",
                        total as f64 / 1_000_000.0, rate / 1_000_000.0, elapsed, eta);
                }
            }
        }
    }
    } // unsafe
}

fn main() {
    let args = Args::parse();

    // Validate prefix is valid base58
    let base58_alphabet = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    for (i, ch) in args.prefix.chars().enumerate() {
        if !base58_alphabet.contains(&(ch as u8)) {
            eprintln!(
                "Error: character '{}' at position {} is not valid base58",
                ch, i
            );
            eprintln!(
                "Base58 alphabet: 123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
            );
            std::process::exit(1);
        }
    }

    // Load inputs
    let wasm_bytes = fs::read(&args.code).unwrap_or_else(|e| {
        eprintln!("Error reading WASM file {:?}: {}", args.code, e);
        std::process::exit(1);
    });
    let params_bytes = fs::read(&args.params).unwrap_or_else(|e| {
        eprintln!("Error reading params file {:?}: {}", args.params, e);
        std::process::exit(1);
    });

    // Precompute code hash (doesn't change)
    let code_hash = blake3::hash(&wasm_bytes);
    let code_hash_bytes: [u8; 32] = *code_hash.as_bytes();

    let threads = args.threads.unwrap_or_else(num_cpus::get);
    let prefix = args.prefix.clone();

    // Precompute the target byte range
    let (low, high) = compute_byte_range(&prefix);
    // Pre-compute u64 for fast first-8-bytes range check
    let low_u64 = u64::from_be_bytes(low[..8].try_into().unwrap());
    let high_u64 = u64::from_be_bytes(high[..8].try_into().unwrap());

    // Check if we can use the midstate-cached fast path.
    // Requires: code_hash(32) + params form exactly 64 bytes (one BLAKE3 block),
    // so that the nonce lands entirely in block 1.
    let fixed_len = 32 + params_bytes.len();
    let use_midstate = fixed_len == 64;

    println!("WASM file:  {:?} ({} bytes)", args.code, wasm_bytes.len());
    println!(
        "Params:     {:?} ({} bytes)",
        args.params,
        params_bytes.len()
    );
    println!(
        "Code hash:  {}",
        bs58::encode(&code_hash_bytes)
            .with_alphabet(bs58::Alphabet::BITCOIN)
            .into_string()
    );
    println!("Prefix:     \"{}\" ({} chars)", prefix, prefix.len());
    println!("Threads:    {}", threads);
    println!(
        "Byte range: {:02x?}..{:02x?} (first 6 bytes)",
        &low[..6],
        &high[..6]
    );

    // Show the current contract ID (no nonce) for reference
    let mut hasher = blake3::Hasher::new();
    hasher.update(&code_hash_bytes);
    hasher.update(&params_bytes);
    let current_id = hasher.finalize();
    let current_id_str = bs58::encode(current_id.as_bytes())
        .with_alphabet(bs58::Alphabet::BITCOIN)
        .into_string();
    println!("Current ID: {} (no nonce)", current_id_str);
    if use_midstate {
        println!("Fast path:  midstate-cached compression (params=32B)");
        let simd_level = if cfg!(target_arch = "x86_64") {
            if std::arch::is_x86_feature_detected!("avx2") { "AVX2 8-way" }
            else if std::arch::is_x86_feature_detected!("ssse3") { "SSSE3 4-way" }
            else { "scalar 1-way" }
        } else { "scalar 1-way" };
        println!("SIMD:       {}", simd_level);
    } else {
        println!("Fast path:  disabled (params != 32B, using blake3::hash)");
    }
    println!();

    // Estimate work from actual byte range width (accounts for 43 vs 44-char encoding)
    let range_width = {
        // Compute (high - low) as big-endian 256-bit, return as f64
        let mut borrow = 0i16;
        let mut width = [0u8; 32];
        for i in (0..32).rev() {
            let diff = high[i] as i16 - low[i] as i16 - borrow;
            if diff < 0 {
                width[i] = (diff + 256) as u8;
                borrow = 1;
            } else {
                width[i] = diff as u8;
                borrow = 0;
            }
        }
        // Convert to f64: find leading byte, then accumulate
        let mut val = 0.0f64;
        for &b in &width {
            val = val * 256.0 + b as f64;
        }
        val
    };
    let two_256: f64 = 2.0f64.powi(256);
    let expected_attempts = two_256 / range_width;
    let naive_space: f64 = 58_f64.powi(prefix.len() as i32);
    if expected_attempts > naive_space * 1.5 {
        // 43-char encoding — show the correction factor
        let factor = expected_attempts / naive_space;
        println!(
            "Expected attempts: ~{:.1e} (~{:.0}x harder than 58^{} due to 43-char base58 encoding)",
            expected_attempts, factor, prefix.len(),
        );
    } else {
        println!(
            "Expected attempts: ~{:.0} (58^{} = ~2^{:.1})",
            naive_space,
            prefix.len(),
            naive_space.log2()
        );
    }
    println!("Searching...");
    println!();

    // Verify our custom compression matches blake3 crate for the first hash
    if use_midstate {
        let mut block0 = [0u8; 64];
        block0[..32].copy_from_slice(&code_hash_bytes);
        block0[32..64].copy_from_slice(&params_bytes);
        let block0_words = b3::words_from_bytes(&block0);
        let cv0 = b3::compress(&b3::IV, &block0_words, 0, 64, b3::CHUNK_START);

        let nonce: u64 = 0;
        let mut block1 = [0u8; 64];
        block1[..8].copy_from_slice(&nonce.to_le_bytes());
        let block1_words = b3::words_from_bytes(&block1);
        let hash_cv = b3::compress(&cv0, &block1_words, 0, 8, b3::CHUNK_END | b3::ROOT);
        let our_hash = b3::cv_to_bytes(&hash_cv);

        let mut check_buf = Vec::new();
        check_buf.extend_from_slice(&code_hash_bytes);
        check_buf.extend_from_slice(&params_bytes);
        check_buf.extend_from_slice(&nonce.to_le_bytes());
        let ref_hash = blake3::hash(&check_buf);

        assert_eq!(
            &our_hash, ref_hash.as_bytes(),
            "BUG: custom compression doesn't match blake3 crate"
        );

        #[cfg(target_arch = "x86_64")]
        {
            use std::arch::x86_64::*;

            if std::arch::is_x86_feature_detected!("avx2") {
                // Test with m1=0 (low nonces) AND m1!=0 (high nonces)
                for base in [0u64, 0xDEAD_BEEF_0000_0000u64] {
                    let m0 = unsafe { _mm256_setr_epi32(
                        base as u32 as i32, (base+1) as u32 as i32,
                        (base+2) as u32 as i32, (base+3) as u32 as i32,
                        (base+4) as u32 as i32, (base+5) as u32 as i32,
                        (base+6) as u32 as i32, (base+7) as u32 as i32,
                    ) };
                    let m1 = unsafe { _mm256_set1_epi32((base >> 32) as u32 as i32) };
                    let cv_8 = unsafe { nway::compress8_avx2(&cv0, m0, m1, 8, b3::CHUNK_END | b3::ROOT) };
                    for i in 0..8u64 {
                        let hash = unsafe { nway::extract_hash_8(&cv_8, i as usize) };
                        let n = base + i;
                        let mut block1_words = [0u32; 16];
                        block1_words[0] = n as u32;
                        block1_words[1] = (n >> 32) as u32;
                        let ref_cv = b3::compress(&cv0, &block1_words, 0, 8, b3::CHUNK_END | b3::ROOT);
                        let ref_hash = b3::cv_to_bytes(&ref_cv);
                        assert_eq!(hash, ref_hash, "BUG: AVX2 8-way lane {} (base=0x{:x}) doesn't match scalar", i, base);
                    }
                }
            }

            if std::arch::is_x86_feature_detected!("ssse3") {
                for base in [0u64, 0xDEAD_BEEF_0000_0000u64] {
                    let m0 = unsafe { _mm_setr_epi32(
                        base as u32 as i32, (base+1) as u32 as i32,
                        (base+2) as u32 as i32, (base+3) as u32 as i32,
                    ) };
                    let m1 = unsafe { _mm_set1_epi32((base >> 32) as u32 as i32) };
                    let cv_4 = unsafe { nway::compress4_ssse3(&cv0, m0, m1, 8, b3::CHUNK_END | b3::ROOT) };
                    for i in 0..4u64 {
                        let hash = unsafe { nway::extract_hash_4(&cv_4, i as usize) };
                        let n = base + i;
                        let mut block1_words = [0u32; 16];
                        block1_words[0] = n as u32;
                        block1_words[1] = (n >> 32) as u32;
                        let ref_cv = b3::compress(&cv0, &block1_words, 0, 8, b3::CHUNK_END | b3::ROOT);
                        let ref_hash = b3::cv_to_bytes(&ref_cv);
                        assert_eq!(hash, ref_hash, "BUG: SSSE3 4-way lane {} (base=0x{:x}) doesn't match scalar", i, base);
                    }
                }
            }
        }
    }

    let found = AtomicBool::new(false);
    let counter = AtomicU64::new(0);
    let start = Instant::now();
    // Store the winning nonce
    let winner = AtomicU64::new(0);

    // Each thread searches a disjoint nonce range
    let chunk_size = u64::MAX / threads as u64;

    std::thread::scope(|s| {
        for thread_id in 0..threads {
            let nonce_start = thread_id as u64 * chunk_size;
            let code_hash_bytes = &code_hash_bytes;
            let params_bytes = &params_bytes;
            let prefix = &prefix;
            let found = &found;
            let counter = &counter;
            let winner = &winner;
            let low = &low;
            let high = &high;

            s.spawn(move || {
                if use_midstate {
                    // Fast path: custom compression with midstate caching.
                    // Pre-compress block 0 (code_hash || params) once, then
                    // only compute block 1 (nonce) per iteration.
                    let mut block0 = [0u8; 64];
                    block0[..32].copy_from_slice(code_hash_bytes);
                    block0[32..64].copy_from_slice(params_bytes);
                    let block0_words = b3::words_from_bytes(&block0);
                    let cv0 = b3::compress(&b3::IV, &block0_words, 0, 64, b3::CHUNK_START);

                    // Try N-way SIMD dispatch
                    #[cfg(target_arch = "x86_64")]
                    {
                        if std::arch::is_x86_feature_detected!("avx2") {
                            unsafe {
                                search_avx2_midstate(&cv0, nonce_start, low, high, low_u64, high_u64, prefix, found, counter, winner, &start, thread_id, expected_attempts);
                            }
                            return;
                        }
                        if std::arch::is_x86_feature_detected!("ssse3") {
                            unsafe {
                                search_ssse3_midstate(&cv0, nonce_start, low, high, low_u64, high_u64, prefix, found, counter, winner, &start, thread_id, expected_attempts);
                            }
                            return;
                        }
                    }

                    // Scalar 1-way fallback
                    let mut block1_words = [0u32; 16];

                    for nonce in nonce_start.. {
                        if nonce & 0x3FF == 0 && found.load(Ordering::Relaxed) {
                            return;
                        }

                        block1_words[0] = nonce as u32;
                        block1_words[1] = (nonce >> 32) as u32;

                        let hash_cv = b3::compress(
                            &cv0, &block1_words, 0, 8,
                            b3::CHUNK_END | b3::ROOT,
                        );

                        let hp = b3::cv_to_u64_be(&hash_cv);
                        if hp >= low_u64 && hp <= high_u64 {
                            let hash_bytes = b3::cv_to_bytes(&hash_cv);
                            if hash_bytes >= *low && hash_bytes <= *high {
                                let id_str = bs58::encode(&hash_bytes)
                                    .with_alphabet(bs58::Alphabet::BITCOIN)
                                    .into_string();

                                if id_str.starts_with(prefix.as_str()) {
                                    winner.store(nonce, Ordering::Relaxed);
                                    found.store(true, Ordering::Relaxed);
                                    let elapsed = start.elapsed();
                                    let total =
                                        counter.load(Ordering::Relaxed) + (nonce - nonce_start);
                                    let rate = total as f64 / elapsed.as_secs_f64();

                                    println!("Found!");
                                    println!("  Contract ID: {}", id_str);
                                    println!("  Nonce:       {} (0x{:016x})", nonce, nonce);
                                    println!("  Nonce bytes: {:?}", nonce.to_le_bytes());
                                    println!("  Time:        {:.2?}", elapsed);
                                    println!("  Attempts:    {}", total);
                                    println!(
                                        "  Rate:        {:.1}M hashes/sec",
                                        rate / 1_000_000.0
                                    );
                                    return;
                                }
                            }
                        }

                        if nonce.wrapping_sub(nonce_start) & 0xFF_FFFF == 0 {
                            counter.fetch_add(0x100_0000, Ordering::Relaxed);
                            if thread_id == 0 {
                                let total = counter.load(Ordering::Relaxed);
                                if total > 0 {
                                    let elapsed = start.elapsed().as_secs_f64();
                                    let rate = total as f64 / elapsed;
                                    let remaining = (expected_attempts - total as f64) / rate;
                                    let eta = if remaining > 0.0 { format_eta(remaining) } else { "soon".into() };
                                    eprint!(
                                        "\r  {:.0}M attempts, {:.1}M/sec, {:.1}s elapsed, ETA ~{}    ",
                                        total as f64 / 1_000_000.0,
                                        rate / 1_000_000.0,
                                        elapsed,
                                        eta,
                                    );
                                }
                            }
                        }
                    }
                } else {
                    // Fallback: use blake3 crate for non-32-byte params
                    let fixed_len = 32 + params_bytes.len();
                    let mut buf = vec![0u8; fixed_len + 8];
                    buf[..32].copy_from_slice(code_hash_bytes);
                    buf[32..fixed_len].copy_from_slice(params_bytes);
                    let nonce_offset = fixed_len;

                    for nonce in nonce_start.. {
                        if nonce & 0x3FF == 0 && found.load(Ordering::Relaxed) {
                            return;
                        }

                        buf[nonce_offset..nonce_offset + 8]
                            .copy_from_slice(&nonce.to_le_bytes());

                        let hash = blake3::hash(&buf);
                        let hash_bytes = hash.as_bytes();

                        let hp = u64::from_be_bytes(hash_bytes[..8].try_into().unwrap());
                        if hp >= low_u64 && hp <= high_u64 {
                            if *hash_bytes >= *low && *hash_bytes <= *high {
                                let id_str = bs58::encode(hash_bytes)
                                    .with_alphabet(bs58::Alphabet::BITCOIN)
                                    .into_string();

                                if id_str.starts_with(prefix.as_str()) {
                                    winner.store(nonce, Ordering::Relaxed);
                                    found.store(true, Ordering::Relaxed);
                                    let elapsed = start.elapsed();
                                    let total =
                                        counter.load(Ordering::Relaxed) + (nonce - nonce_start);
                                    let rate = total as f64 / elapsed.as_secs_f64();

                                    println!("Found!");
                                    println!("  Contract ID: {}", id_str);
                                    println!("  Nonce:       {} (0x{:016x})", nonce, nonce);
                                    println!("  Nonce bytes: {:?}", nonce.to_le_bytes());
                                    println!("  Time:        {:.2?}", elapsed);
                                    println!("  Attempts:    {}", total);
                                    println!(
                                        "  Rate:        {:.1}M hashes/sec",
                                        rate / 1_000_000.0
                                    );
                                    return;
                                }
                            }
                        }

                        if nonce.wrapping_sub(nonce_start) & 0xFF_FFFF == 0 {
                            counter.fetch_add(0x100_0000, Ordering::Relaxed);
                            if thread_id == 0 {
                                let total = counter.load(Ordering::Relaxed);
                                if total > 0 {
                                    let elapsed = start.elapsed().as_secs_f64();
                                    let rate = total as f64 / elapsed;
                                    let remaining = (expected_attempts - total as f64) / rate;
                                    let eta = if remaining > 0.0 { format_eta(remaining) } else { "soon".into() };
                                    eprint!(
                                        "\r  {:.0}M attempts, {:.1}M/sec, {:.1}s elapsed, ETA ~{}    ",
                                        total as f64 / 1_000_000.0,
                                        rate / 1_000_000.0,
                                        elapsed,
                                        eta,
                                    );
                                }
                            }
                        }
                    }
                }
            });
        }
    });

    if !found.load(Ordering::Relaxed) {
        eprintln!("Exhausted search space without finding a match");
        std::process::exit(1);
    }

    // Write output parameters file if requested
    let nonce = winner.load(Ordering::Relaxed);
    let output_path = args.output.unwrap_or_else(|| {
        let mut p = args.params.clone();
        let stem = p.file_stem().unwrap().to_string_lossy().to_string();
        p.set_file_name(format!("{}.vanity", stem));
        p
    });

    let mut out_params = params_bytes.clone();
    out_params.extend_from_slice(&nonce.to_le_bytes());
    fs::write(&output_path, &out_params).unwrap_or_else(|e| {
        eprintln!("Error writing output file {:?}: {}", output_path, e);
        std::process::exit(1);
    });
    println!();
    println!(
        "Wrote {}-byte parameters to {:?}",
        out_params.len(),
        output_path
    );
}
