use std::{fs, path::PathBuf};

use clap::Parser;

/// Apply a vanity nonce to contract parameters and verify the resulting contract ID.
///
/// Takes a nonce found by freenet-vanity-id and combines it with the original
/// parameters file to produce the nonce-extended parameters ready for deployment.
#[derive(Parser)]
#[command(name = "freenet-apply-nonce")]
struct Args {
    /// Path to the contract WASM file
    #[arg(short = 'c', long)]
    code: PathBuf,

    /// Path to the original parameters file (without nonce)
    #[arg(short = 'p', long)]
    params: PathBuf,

    /// Nonce value: decimal, 0x hex, [byte,array], or paste finder output
    #[arg(short = 'n', long)]
    nonce: Option<String>,

    /// Output path for nonce-extended parameters
    #[arg(short = 'o', long)]
    output: Option<PathBuf>,
}

fn parse_nonce(s: &str) -> Result<u64, String> {
    let s = s.trim();

    // Byte array: [171, 141, 0, 161, 1, 0, 0, 32]
    if s.starts_with('[') && s.ends_with(']') {
        let inner = &s[1..s.len() - 1];
        let bytes: Vec<u8> = inner
            .split(',')
            .map(|b| b.trim().parse::<u8>())
            .collect::<Result<_, _>>()
            .map_err(|e| format!("invalid byte array: {}", e))?;
        if bytes.len() != 8 {
            return Err(format!("expected 8 bytes, got {}", bytes.len()));
        }
        return Ok(u64::from_le_bytes(bytes.try_into().unwrap()));
    }

    // Hex: 0x20000001a1008dab
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).map_err(|e| format!("invalid hex nonce: {}", e));
    }

    // Decimal
    s.parse::<u64>().map_err(|e| format!("invalid nonce: {}", e))
}

/// Extract nonce from finder output pasted on stdin.
fn parse_finder_output(input: &str) -> Result<u64, String> {
    for line in input.lines() {
        let line = line.trim();
        // "  Nonce bytes: [171, 141, 0, 161, 1, 0, 0, 32]"
        if let Some(rest) = line.strip_prefix("Nonce bytes:") {
            return parse_nonce(rest.trim());
        }
        // "  Nonce:       2305843016209829291 (0x20000001a1008dab)"
        if let Some(rest) = line.strip_prefix("Nonce:") {
            let val = rest.trim().split_whitespace().next().unwrap_or("");
            return parse_nonce(val);
        }
    }
    Err("no nonce found in input — expected freenet-vanity-id output".into())
}

fn main() {
    let args = Args::parse();

    let nonce = if let Some(ref n) = args.nonce {
        parse_nonce(n)
    } else {
        // Read finder output from stdin
        eprintln!("No --nonce given, reading freenet-vanity-id output from stdin...");
        let mut input = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut input)
            .map_err(|e| format!("failed to read stdin: {}", e))
            .and_then(|_| parse_finder_output(&input))
    }
    .unwrap_or_else(|e| {
        eprintln!("Error: {}", e);
        std::process::exit(1);
    });

    let wasm_bytes = fs::read(&args.code).unwrap_or_else(|e| {
        eprintln!("Error reading WASM file {:?}: {}", args.code, e);
        std::process::exit(1);
    });
    let params_bytes = fs::read(&args.params).unwrap_or_else(|e| {
        eprintln!("Error reading params file {:?}: {}", args.params, e);
        std::process::exit(1);
    });

    let code_hash = blake3::hash(&wasm_bytes);
    let code_hash_bytes: [u8; 32] = *code_hash.as_bytes();

    // Compute contract ID with nonce
    let mut buf = Vec::with_capacity(32 + params_bytes.len() + 8);
    buf.extend_from_slice(&code_hash_bytes);
    buf.extend_from_slice(&params_bytes);
    buf.extend_from_slice(&nonce.to_le_bytes());
    let hash = blake3::hash(&buf);
    let contract_id = bs58::encode(hash.as_bytes())
        .with_alphabet(bs58::Alphabet::BITCOIN)
        .into_string();

    // Also compute the ID without nonce for comparison
    let mut buf_no_nonce = Vec::with_capacity(32 + params_bytes.len());
    buf_no_nonce.extend_from_slice(&code_hash_bytes);
    buf_no_nonce.extend_from_slice(&params_bytes);
    let hash_no_nonce = blake3::hash(&buf_no_nonce);
    let original_id = bs58::encode(hash_no_nonce.as_bytes())
        .with_alphabet(bs58::Alphabet::BITCOIN)
        .into_string();

    println!("WASM file:   {:?} ({} bytes)", args.code, wasm_bytes.len());
    println!("Params:      {:?} ({} bytes)", args.params, params_bytes.len());
    println!("Nonce:       {} (0x{:016x})", nonce, nonce);
    println!("Original ID: {}", original_id);
    println!("Vanity ID:   {}", contract_id);

    // Write output
    let output_path = args.output.unwrap_or_else(|| {
        let mut p = args.params.clone();
        let stem = p.file_stem().unwrap().to_string_lossy().to_string();
        p.set_file_name(format!("{}.vanity", stem));
        p
    });

    let mut out_params = params_bytes;
    out_params.extend_from_slice(&nonce.to_le_bytes());
    fs::write(&output_path, &out_params).unwrap_or_else(|e| {
        eprintln!("Error writing output file {:?}: {}", output_path, e);
        std::process::exit(1);
    });
    println!("Output:      {:?} ({} bytes)", output_path, out_params.len());
}
