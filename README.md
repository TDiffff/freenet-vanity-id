# freenet-vanity-id

Generate vanity Freenet contract IDs by grinding a nonce appended to contract parameters.

A Freenet contract ID is `base58(BLAKE3(BLAKE3(wasm_code) || parameters || nonce))`. This tool finds a nonce such that the resulting ID starts with a desired prefix.

## Usage

```
freenet-vanity-id \
  -c <contract.wasm> \
  -p <parameters.bin> \
  -x <prefix> \
  [-t <threads>] \
  [-o <output.vanity>]
```

**Arguments:**

| Flag | Description |
|------|-------------|
| `-c, --code` | Path to the contract WASM file |
| `-p, --params` | Path to the parameters file (e.g. 32-byte Ed25519 pubkey) |
| `-x, --prefix` | Desired base58 prefix (case-sensitive) |
| `-t, --threads` | Number of threads (default: all cores) |
| `-o, --output` | Output path for nonce-extended parameters (default: `<params>.vanity`) |

**Example:**

```
freenet-vanity-id \
  -c target/wasm32-unknown-unknown/release/web_container_contract.wasm \
  -p target/deploy/webapp-params.bin \
  -x Search
```

The output `.vanity` file contains the original parameters with the 8-byte nonce appended. Use this file as the contract parameters when deploying — the contract must accept parameters longer than the original (ignoring trailing bytes).

## Building

```
RUSTFLAGS="-C target-cpu=native" cargo build --release
```

The `target-cpu=native` flag is important — it enables compile-time SIMD detection, which the SSSE3 compression path relies on for full performance.

## Expected search times

Search time depends on prefix length. Each base58 character multiplies the search space by 58. Times below are estimates at 35M hashes/sec (8-thread i7-8550U). Scale linearly with hash rate.

```
┌────────┬──────────────────┬─────────────────┬──────────────────┐
│ Prefix │ Search space     │ Bits            │ Expected time    │
├────────┼──────────────────┼─────────────────┼──────────────────┤
│ 1 char │ 58               │ ~5.9            │ instant          │
│ 2 char │ 3,364            │ ~11.7           │ instant          │
│ 3 char │ 195,112          │ ~17.6           │ < 1 second       │
│ 4 char │ 11.3M            │ ~23.4           │ < 1 second       │
│ 5 char │ 656M             │ ~29.3           │ ~19 seconds      │
│ 6 char │ 38.1B            │ ~35.1           │ ~18 minutes      │
│ 7 char │ 2.2T             │ ~41.0           │ ~17 hours        │
│ 8 char │ 128T             │ ~46.9           │ ~42 days         │
└────────┴──────────────────┴─────────────────┴──────────────────┘
```

These are average times — actual results follow a geometric distribution, so you might get lucky (or not). A 6-character prefix is the practical sweet spot for a single machine.

## How it works

The tool computes `BLAKE3(BLAKE3(wasm) || params || nonce)` for sequential nonce values across multiple threads, checking if the result's base58 encoding starts with the desired prefix.

### Optimizations

**1. SSSE3 midstate-cached compression**

The 72-byte hash input (32-byte code hash + 32-byte params + 8-byte nonce) spans two BLAKE3 64-byte blocks. Block 0 (code_hash || params) is constant across all trials. The tool implements a raw BLAKE3 compression function using SSSE3 intrinsics (`_mm_shuffle_epi8`, `_mm_add_epi32`, etc.) and caches the chaining value from block 0. Each trial only computes block 1 (the nonce) — one compression call instead of two.

This avoids the `blake3` crate's `Hasher` struct entirely, which is 1920 bytes and dominates per-hash cost for small inputs when allocated on the stack each call.

**2. u64 range pre-check**

Instead of base58-encoding every hash (expensive), the tool precomputes a `[u8; 32]` byte range that corresponds to the desired prefix. The first 8 bytes of the hash are compared as a single `u64` — one comparison instead of a 32-byte lexicographic compare. Only candidates passing this fast check proceed to full base58 verification.

**3. Parallel nonce search**

Threads search disjoint nonce ranges with minimal synchronization. A shared `AtomicBool` is checked every 1024 iterations (amortized cost ~0) to signal early termination when any thread finds a match.

## Base58 alphabet

Freenet uses the Bitcoin base58 alphabet:

```
123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz
```

Note the missing characters: `0`, `O`, `I`, `l` (zero, uppercase O, uppercase I, lowercase L).

## License

AGPL-3.0 — see [LICENSE.md](LICENSE.md)
