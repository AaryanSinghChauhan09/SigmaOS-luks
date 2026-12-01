# SigmaOS-luks

LUKS disk encryption helpers for SigmaOS.

## Purpose

Provides tools and utilities for managing LUKS (Linux Unified Key Setup) disk encryption on SigmaOS systems. Inspired by Arch Linux's encryption tools and SigmaOS's security features.

## Features

- **Format**: Create encrypted partitions and containers
- **Open/Close**: Manage encrypted volumes
- **Key management**: Add/remove/change passphrases
- **Backup/Restore**: Backup and restore LUKS headers
- **Status**: Check encryption status
- **Benchmark**: Test encryption performance

## Usage

```bash
# Format a partition
sigmaos-luks format /dev/sda2

# Open encrypted volume
sigmaos-luks open /dev/sda2 mydata

# Close encrypted volume
sigmaos-luks close mydata

# Add key
sigmaos-luks add-key /dev/sda2

# Remove key
sigmaos-luks remove-key /dev/sda2

# Change passphrase
sigmaos-luks change-passphrase /dev/sda2

# Backup header
sigmaos-luks backup-header /dev/sda2

# Restore header
sigmaos-luks restore-header /dev/sda2 backup.img

# Check status
sigmaos-luks status /dev/sda2

# Benchmark
sigmaos-luks benchmark
```

## Security

- Uses AES-XTS-plain64 with 512-bit keys by default
- PBKDF2 key derivation with 100000 iterations
- Secure memory handling (mlock)
- Header checksums for integrity

## See Also

- [SigmaOS-tpm](https://github.com/AaryanSinghChauhan09/SigmaOS-tpm) — TPM integration
- [SigmaOS-ISO](https://github.com/AaryanSinghChauhan09/SigmaOS-ISO) — ISO build system
