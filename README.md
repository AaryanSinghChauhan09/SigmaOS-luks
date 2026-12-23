# SigmaOS-luks

LUKS device/volume **state registry** for SigmaOS — tracks which block
devices are LUKS-formatted and which named volumes are open/mounted.

- **Category:** Security
- **Language:** Rust

> **Scope note:** this component does **not** perform encryption. It
> keeps a JSON registry (`$XDG_STATE_HOME/sigmaos/luks.json`, fallback
> `/var/lib/sigmaos/luks.json`) of device and volume state. `format`
> marks a device as LUKS, and `open`/`close` flip in-memory volume
> flags — no `cryptsetup` calls, key management, or header operations
> happen here. Actual disk encryption on SigmaOS is done by
> `cryptsetup`/`systemd-cryptsetup` (see `SigmaOS-install --encrypt`
> and the Debian d-i preseed path in `SigmaOS-ISO`).

## Model

- `LuksManager` → `LuksState` (enabled flag, device map, timestamps)
- `LuksDevice` per block device → `EncryptedVolume` records with a
  `LuksConfig` (cipher `aes-xts-plain64`, 512-bit key, SHA-512,
  100k PBKDF iterations, LUKS2 — defaults only; not applied anywhere)
- Volumes carry open/closed state and an optional mount point

## CLI

```
sigmaos-luks register <device>              # track a device
sigmaos-luks unregister <device>
sigmaos-luks list                           # all registered devices
sigmaos-luks format <device>                # mark device as LUKS
sigmaos-luks is-luks <device>               # check flag
sigmaos-luks add-volume <device> <name>     # create volume record
sigmaos-luks remove-volume <device> <name>
sigmaos-luks open <device> <name>           # mark volume open
sigmaos-luks close <device> <name>
sigmaos-luks set-mount <device> <name> <path>
sigmaos-luks list-volumes                   # all volumes
sigmaos-luks list-open                      # open volumes only
sigmaos-luks enable / disable               # master switch
sigmaos-luks status                         # counts + enabled flag
```

## Build & Test

```sh
cargo build
cargo test --offline
cargo clippy
cargo fmt
```

Part of the SigmaOS multi-repository component ecosystem.

## What's next

- Declared next milestone: Add TPM integration
- Regression-watch: keep parity audits green, respond to fleet issues, and document behavior changes in `wiki/`.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS-tpm](https://github.com/AaryanSinghChauhan09/SigmaOS-tpm) — TPM 2.0 utility (tpm2-tools wrapper) — TPM (Trusted Platform Module) security tools for SigmaOS
- [SigmaOS-install](https://github.com/AaryanSinghChauhan09/SigmaOS-install) — installer with `--encrypt` LUKS2 path
- [SigmaOS-secureboot](https://github.com/AaryanSinghChauhan09/SigmaOS-secureboot) — MOK enrolment + EFI signing
- [SigmaOS-ISO](https://github.com/AaryanSinghChauhan09/SigmaOS-ISO) — ISO build system
