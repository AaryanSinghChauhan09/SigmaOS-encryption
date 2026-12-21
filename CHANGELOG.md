# Changelog

## Unreleased

### Added

- Add encryption CLI: file enc/dec + persistent volume/key registry (2026-12-08, `e420b72`)
- Add real AEAD crypto; enforce volume/key state machine (2026-12-07, `0dde5d9`)

### Changed

- un-consolidate: real AEAD crypto primitives + key/volume manager — mint-encryption-tool covers LUKS only (2026-12-08, `1044690`)
- docs+api: document enums, add accessors for volume/key metadata (2026-12-07, `b50c63d`)
- Update wiki: Standardize format with AAA pattern, principles, architecture (2026-11-22, `427dd04`)
