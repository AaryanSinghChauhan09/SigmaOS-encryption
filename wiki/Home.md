# SigmaOS-encryption

AEAD encryption primitives (ChaCha20-Poly1305, AES-256-GCM, PBKDF2) and volume/key management

## Overview

`SigmaOS-encryption` — AEAD encryption primitives (ChaCha20-Poly1305, AES-256-GCM, PBKDF2) and volume/key management. It follows the fleet-wide
engineering principles: single responsibility, fail-fast errors, secure
defaults, AAA-tested code, and SigmaOS identity only.

## Component Contract

See `COMPONENT.toml` for the machine-readable contract (`provides`,
`depends_on`, maturity). See `AGENTS.md` for agent/contributor rules.

## See Also

- [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet connector and registry
