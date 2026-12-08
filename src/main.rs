//! SigmaOS-encryption CLI — file encryption + encrypted-volume registry.
//!
//! File commands (real crypto: ChaCha20-Poly1305 / AES-256-GCM, PBKDF2):
//!   enc <in> <out> <pass> [--cipher chacha20|aes256] [--aad TEXT]
//!   dec <in> <out> <pass> [--cipher chacha20|aes256] [--aad TEXT]
//!
//! Registry commands (persisted at $XDG_DATA_HOME/sigmaos/encryption.json):
//!   key-add <id> <name> [--type passphrase|keyfile|token] [--cipher C] [--bits N]
//!   key-list | key-remove <id>
//!   vol-create <id> <name> <device> [--cipher C] [--key KEYID]
//!   vol-list | vol-unlock <id> <keyid> | vol-lock <id>
//!   vol-activate <id> | vol-deactivate <id> | vol-remove <id>

use encryption::crypto::{decrypt, derive_key, encrypt, random_salt};
use encryption::sigmaencryptionmanager::{CipherAlgorithm, EncryptionManager, KeyType};
use std::path::PathBuf;
use std::process::exit;

const MAGIC: &[u8] = b"SIGENC1\0";
const SALT_LEN_V: usize = 16;

fn db_path() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
        return PathBuf::from(xdg).join("sigmaos/encryption.json");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".local/share/sigmaos/encryption.json");
    }
    PathBuf::from("/tmp/sigmaos-encryption.json")
}

fn usage() -> ! {
    eprintln!("Usage: sigmaos-encryption <command> [args]");
    eprintln!("File: enc dec | Registry: key-add key-list key-remove vol-*");
    exit(2);
}

fn cipher_of(s: Option<&String>) -> CipherAlgorithm {
    match s.map(String::as_str) {
        Some("aes256") => CipherAlgorithm::Aes256,
        _ => CipherAlgorithm::ChaCha20,
    }
}

fn aad_of(args: &[String]) -> Vec<u8> {
    args.iter()
        .position(|a| a == "--aad")
        .and_then(|i| args.get(i + 1))
        .map(|s| s.as_bytes().to_vec())
        .unwrap_or_default()
}

fn cipher_arg(args: &[String]) -> CipherAlgorithm {
    cipher_of(
        args.iter()
            .position(|a| a == "--cipher")
            .and_then(|i| args.get(i + 1)),
    )
}

fn file_cmd(enc: bool, args: &[String]) -> ! {
    let input = args.get(1).map(String::as_str).unwrap_or_else(|| usage());
    let output = args.get(2).map(String::as_str).unwrap_or_else(|| usage());
    let pass = args.get(3).map(String::as_str).unwrap_or_else(|| usage());
    let cipher = cipher_arg(args);
    let aad = aad_of(args);

    let data = std::fs::read(input).unwrap_or_else(|e| {
        eprintln!("sigmaos-encryption: cannot read {input}: {e}");
        exit(1);
    });
    let salt = random_salt();
    let key = derive_key(pass.as_bytes(), &salt);
    let result = if enc {
        // MAGIC || salt || nonce||ct (encrypt prepends its own nonce)
        match encrypt(cipher, &key, &aad, &data) {
            Ok(blob) => {
                let mut out = Vec::with_capacity(MAGIC.len() + salt.len() + blob.len());
                out.extend_from_slice(MAGIC);
                out.extend_from_slice(&salt);
                out.extend_from_slice(&blob);
                out
            }
            Err(e) => {
                eprintln!("sigmaos-encryption: {e}");
                exit(1);
            }
        }
    } else {
        let head = MAGIC.len() + SALT_LEN_V;
        if data.len() < head || &data[..MAGIC.len()] != MAGIC {
            eprintln!("sigmaos-encryption: not a sigmaos-encryption file (bad magic)");
            exit(1);
        }
        let salt: [u8; SALT_LEN_V] = data[MAGIC.len()..head].try_into().unwrap();
        let key = derive_key(pass.as_bytes(), &salt);
        match decrypt(cipher, &key, &aad, &data[head..]) {
            Ok(pt) => pt,
            Err(e) => {
                eprintln!("sigmaos-encryption: {e}");
                exit(1);
            }
        }
    };
    if let Err(e) = std::fs::write(output, &result) {
        eprintln!("sigmaos-encryption: cannot write {output}: {e}");
        exit(1);
    }
    println!(
        "{} {} -> {} ({} bytes)",
        if enc { "encrypted" } else { "decrypted" },
        input,
        output,
        result.len()
    );
    exit(0);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }

    match args[0].as_str() {
        "enc" => file_cmd(true, &args),
        "dec" => file_cmd(false, &args),
        _ => {}
    }

    let path = db_path();
    let mut mgr = EncryptionManager::load(&path).unwrap_or_else(|e| {
        eprintln!("sigmaos-encryption: {e}");
        exit(1);
    });
    let mut dirty = false;

    match args[0].as_str() {
        "key-add" => {
            let id = args.get(1).map(String::as_str).unwrap_or_else(|| usage());
            let name = args.get(2).map(String::as_str).unwrap_or(id);
            let ktype = match args
                .iter()
                .position(|a| a == "--type")
                .and_then(|i| args.get(i + 1))
                .map(String::as_str)
            {
                Some("keyfile") => KeyType::KeyFile,
                Some("token") => KeyType::Token,
                _ => KeyType::Passphrase,
            };
            let cipher = cipher_arg(&args);
            let bits: u32 = args
                .iter()
                .position(|a| a == "--bits")
                .and_then(|i| args.get(i + 1))
                .and_then(|s| s.parse().ok())
                .unwrap_or(256);
            match mgr.create_key(id.into(), name.into(), ktype, cipher, bits) {
                Ok(_) => {
                    dirty = true;
                    println!("key {id} added");
                }
                Err(e) => {
                    eprintln!("sigmaos-encryption: {e}");
                    exit(1);
                }
            }
        }
        "key-list" => {
            for k in mgr.get_keys() {
                println!(
                    "{}\t{}\t{:?}\t{:?}\t{}bit",
                    k.id(),
                    k.name(),
                    k.key_type(),
                    k.algorithm(),
                    k.key_size_bits()
                );
            }
        }
        "key-remove" => {
            let id = args.get(1).map(String::as_str).unwrap_or_else(|| usage());
            match mgr.remove_key(id) {
                Ok(()) => {
                    dirty = true;
                    println!("key {id} removed");
                }
                Err(e) => {
                    eprintln!("sigmaos-encryption: {e}");
                    exit(1);
                }
            }
        }
        "vol-create" => {
            let id = args.get(1).map(String::as_str).unwrap_or_else(|| usage());
            let name = args.get(2).map(String::as_str).unwrap_or(id);
            let dev = args.get(3).map(String::as_str).unwrap_or_else(|| usage());
            let cipher = cipher_arg(&args);
            let key = args
                .iter()
                .position(|a| a == "--key")
                .and_then(|i| args.get(i + 1))
                .map(String::to_string);
            match mgr.create_volume(id.into(), name.into(), dev.into(), cipher, key) {
                Ok(_) => {
                    dirty = true;
                    println!("volume {id} created");
                }
                Err(e) => {
                    eprintln!("sigmaos-encryption: {e}");
                    exit(1);
                }
            }
        }
        "vol-list" => {
            for v in mgr.get_volumes() {
                println!(
                    "{}\t{}\t{}\t{:?}\tkey={}",
                    v.id(),
                    v.name(),
                    v.device_path(),
                    v.state(),
                    v.key_id().unwrap_or("-")
                );
            }
        }
        "vol-unlock" | "vol-lock" | "vol-activate" | "vol-deactivate" | "vol-remove" => {
            let id = args.get(1).map(String::as_str).unwrap_or_else(|| usage());
            let r = match args[0].as_str() {
                "vol-unlock" => {
                    let kid = args.get(2).map(String::as_str).unwrap_or_else(|| usage());
                    mgr.unlock_volume(id, kid)
                }
                "vol-lock" => mgr.lock_volume(id),
                "vol-activate" => mgr.activate_volume(id),
                "vol-deactivate" => mgr.deactivate_volume(id),
                _ => mgr.remove_volume(id),
            };
            match r {
                Ok(()) => {
                    dirty = true;
                    println!("{}: ok", args[0]);
                }
                Err(e) => {
                    eprintln!("sigmaos-encryption: {e}");
                    exit(1);
                }
            }
        }
        _ => usage(),
    }

    if dirty {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Err(e) = mgr.save(&path) {
            eprintln!("sigmaos-encryption: failed to save: {e}");
            exit(1);
        }
    }
}
