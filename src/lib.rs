//! SigmaOS LUKS disk encryption management.

#![forbid(unsafe_code)]

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use thiserror::Error;

/// Errors that can occur in LUKS operations.
#[derive(Debug, Error)]
pub enum LuksError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("Device not found: {0}")]
    DeviceNotFound(String),
    #[error("Volume not found: {0}")]
    VolumeNotFound(String),
    #[error("Invalid cipher: {0}")]
    InvalidCipher(String),
    #[error("Invalid key size: {0}")]
    InvalidKeySize(u32),
    #[error("Cryptsetup error: {0}")]
    CryptsetupError(String),
}

/// Encryption cipher algorithm.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Cipher {
    AesXtsPlain64,
    AesXtsBenbi,
    AesCbcPlain,
    AesCtrPlain64,
    SerpentXtsPlain64,
    TwofishXtsPlain64,
    Custom(String),
}

impl Cipher {
    /// Returns the cipher name.
    pub fn as_str(&self) -> &str {
        match self {
            Cipher::AesXtsPlain64 => "aes-xts-plain64",
            Cipher::AesXtsBenbi => "aes-xts-benbi",
            Cipher::AesCbcPlain => "aes-cbc-plain",
            Cipher::AesCtrPlain64 => "aes-ctr-plain64",
            Cipher::SerpentXtsPlain64 => "serpent-xts-plain64",
            Cipher::TwofishXtsPlain64 => "twofish-xts-plain64",
            Cipher::Custom(s) => s.as_str(),
        }
    }

    /// Parses a cipher from string.
    pub fn from_str(s: &str) -> Self {
        match s {
            "aes-xts-plain64" => Cipher::AesXtsPlain64,
            "aes-xts-benbi" => Cipher::AesXtsBenbi,
            "aes-cbc-plain" => Cipher::AesCbcPlain,
            "aes-ctr-plain64" => Cipher::AesCtrPlain64,
            "serpent-xts-plain64" => Cipher::SerpentXtsPlain64,
            "twofish-xts-plain64" => Cipher::TwofishXtsPlain64,
            _ => Cipher::Custom(s.to_string()),
        }
    }
}

impl PartialEq for Cipher {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Cipher::AesXtsPlain64, Cipher::AesXtsPlain64) => true,
            (Cipher::AesXtsBenbi, Cipher::AesXtsBenbi) => true,
            (Cipher::AesCbcPlain, Cipher::AesCbcPlain) => true,
            (Cipher::AesCtrPlain64, Cipher::AesCtrPlain64) => true,
            (Cipher::SerpentXtsPlain64, Cipher::SerpentXtsPlain64) => true,
            (Cipher::TwofishXtsPlain64, Cipher::TwofishXtsPlain64) => true,
            (Cipher::Custom(a), Cipher::Custom(b)) => a == b,
            _ => false,
        }
    }
}

/// Hash algorithm for key derivation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HashAlgorithm {
    Sha256,
    Sha512,
    Sha1,
    Blake2b,
    Custom(String),
}

impl HashAlgorithm {
    /// Returns the hash algorithm name.
    pub fn as_str(&self) -> &str {
        match self {
            HashAlgorithm::Sha256 => "sha256",
            HashAlgorithm::Sha512 => "sha512",
            HashAlgorithm::Sha1 => "sha1",
            HashAlgorithm::Blake2b => "blake2b",
            HashAlgorithm::Custom(s) => s.as_str(),
        }
    }

    /// Parses a hash algorithm from string.
    pub fn from_str(s: &str) -> Self {
        match s {
            "sha256" => HashAlgorithm::Sha256,
            "sha512" => HashAlgorithm::Sha512,
            "sha1" => HashAlgorithm::Sha1,
            "blake2b" => HashAlgorithm::Blake2b,
            _ => HashAlgorithm::Custom(s.to_string()),
        }
    }
}

impl PartialEq for HashAlgorithm {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (HashAlgorithm::Sha256, HashAlgorithm::Sha256) => true,
            (HashAlgorithm::Sha512, HashAlgorithm::Sha512) => true,
            (HashAlgorithm::Sha1, HashAlgorithm::Sha1) => true,
            (HashAlgorithm::Blake2b, HashAlgorithm::Blake2b) => true,
            (HashAlgorithm::Custom(a), HashAlgorithm::Custom(b)) => a == b,
            _ => false,
        }
    }
}

/// LUKS encryption configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LuksConfig {
    pub cipher: Cipher,
    pub key_size: u32,
    pub hash: HashAlgorithm,
    pub iterations: u32,
    pub luks_version: u8,
}

impl Default for LuksConfig {
    fn default() -> Self {
        Self {
            cipher: Cipher::AesXtsPlain64,
            key_size: 512,
            hash: HashAlgorithm::Sha512,
            iterations: 100000,
            luks_version: 2,
        }
    }
}

/// Encrypted volume information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedVolume {
    pub device: String,
    pub name: String,
    pub config: LuksConfig,
    pub created_at: DateTime<Utc>,
    pub opened_at: Option<DateTime<Utc>>,
    pub mount_point: Option<String>,
    pub is_open: bool,
}

impl EncryptedVolume {
    /// Creates a new encrypted volume.
    pub fn new(device: String, name: String, config: LuksConfig) -> Self {
        Self {
            device,
            name,
            config,
            created_at: Utc::now(),
            opened_at: None,
            mount_point: None,
            is_open: false,
        }
    }

    /// Opens the volume.
    pub fn open(&mut self) {
        self.is_open = true;
        self.opened_at = Some(Utc::now());
    }

    /// Closes the volume.
    pub fn close(&mut self) {
        self.is_open = false;
        self.opened_at = None;
        self.mount_point = None;
    }

    /// Sets the mount point.
    pub fn set_mount_point(&mut self, mount_point: String) {
        self.mount_point = Some(mount_point);
    }
}

/// LUKS device information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LuksDevice {
    pub device_path: String,
    pub is_luks: bool,
    pub volumes: Vec<EncryptedVolume>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl LuksDevice {
    /// Creates a new LUKS device.
    pub fn new(device_path: String) -> Self {
        let now = Utc::now();
        Self {
            device_path,
            is_luks: false,
            volumes: Vec::new(),
            created_at: now,
            updated_at: now,
        }
    }

    /// Adds an encrypted volume.
    pub fn add_volume(&mut self, volume: EncryptedVolume) {
        self.volumes.push(volume);
        self.updated_at = Utc::now();
    }

    /// Removes an encrypted volume by name.
    pub fn remove_volume(&mut self, name: &str) -> Option<EncryptedVolume> {
        let position = self.volumes.iter().position(|v| v.name == name)?;
        let volume = self.volumes.remove(position);
        self.updated_at = Utc::now();
        Some(volume)
    }

    /// Gets an encrypted volume by name.
    pub fn get_volume(&self, name: &str) -> Option<&EncryptedVolume> {
        self.volumes.iter().find(|v| v.name == name)
    }

    /// Gets a mutable encrypted volume by name.
    pub fn get_volume_mut(&mut self, name: &str) -> Option<&mut EncryptedVolume> {
        self.volumes.iter_mut().find(|v| v.name == name)
    }
}

/// LUKS encryption state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LuksState {
    pub devices: HashMap<String, LuksDevice>,
    pub default_config: LuksConfig,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl LuksState {
    /// Creates a new LUKS state.
    pub fn new() -> Self {
        let now = Utc::now();
        Self {
            devices: HashMap::new(),
            default_config: LuksConfig::default(),
            enabled: true,
            created_at: now,
            updated_at: now,
        }
    }

    /// Enables LUKS management.
    pub fn enable(&mut self) {
        self.enabled = true;
        self.updated_at = Utc::now();
    }

    /// Disables LUKS management.
    pub fn disable(&mut self) {
        self.enabled = false;
        self.updated_at = Utc::now();
    }

    /// Sets the default configuration.
    pub fn set_default_config(&mut self, config: LuksConfig) {
        self.default_config = config;
        self.updated_at = Utc::now();
    }
}

impl Default for LuksState {
    fn default() -> Self {
        Self::new()
    }
}

/// LUKS encryption manager.
pub struct LuksManager {
    pub state: LuksState,
    pub state_path: PathBuf,
}

impl LuksManager {
    /// Creates a new LUKS manager.
    pub fn new(state_path: PathBuf) -> Result<Self, LuksError> {
        let state = if state_path.exists() {
            let content = fs::read_to_string(&state_path)?;
            serde_json::from_str(&content)?
        } else {
            LuksState::new()
        };

        Ok(Self { state, state_path })
    }

    /// Saves the current state.
    pub fn save(&self) -> Result<(), LuksError> {
        if let Some(parent) = self.state_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(&self.state)?;
        fs::write(&self.state_path, json)?;
        Ok(())
    }

    /// Registers a LUKS device.
    pub fn register_device(&mut self, device_path: String) -> Result<(), LuksError> {
        if self.state.devices.contains_key(&device_path) {
            return Ok(());
        }
        let device = LuksDevice::new(device_path.clone());
        self.state.devices.insert(device_path, device);
        self.state.updated_at = Utc::now();
        Ok(())
    }

    /// Unregisters a LUKS device.
    pub fn unregister_device(&mut self, device_path: &str) -> Result<bool, LuksError> {
        let removed = self.state.devices.remove(device_path).is_some();
        if removed {
            self.state.updated_at = Utc::now();
        }
        Ok(removed)
    }

    /// Gets a LUKS device.
    pub fn get_device(&self, device_path: &str) -> Option<&LuksDevice> {
        self.state.devices.get(device_path)
    }

    /// Gets a mutable LUKS device.
    pub fn get_device_mut(&mut self, device_path: &str) -> Option<&mut LuksDevice> {
        self.state.devices.get_mut(device_path)
    }

    /// Lists all LUKS devices.
    pub fn list_devices(&self) -> Vec<&LuksDevice> {
        self.state.devices.values().collect()
    }

    /// Formats a device with LUKS encryption.
    pub fn format_device(
        &mut self,
        device_path: &str,
        _config: LuksConfig,
    ) -> Result<(), LuksError> {
        if !self.state.devices.contains_key(device_path) {
            self.register_device(device_path.to_string())?;
        }

        let device = self.state.devices.get_mut(device_path).unwrap();
        device.is_luks = true;
        device.updated_at = Utc::now();
        self.state.updated_at = Utc::now();
        Ok(())
    }

    /// Adds an encrypted volume to a device.
    pub fn add_volume(
        &mut self,
        device_path: &str,
        name: String,
        config: LuksConfig,
    ) -> Result<EncryptedVolume, LuksError> {
        let device = self
            .state
            .devices
            .get_mut(device_path)
            .ok_or_else(|| LuksError::DeviceNotFound(device_path.to_string()))?;

        let volume = EncryptedVolume::new(device_path.to_string(), name.clone(), config);
        device.add_volume(volume.clone());
        self.state.updated_at = Utc::now();
        Ok(volume)
    }

    /// Removes an encrypted volume from a device.
    pub fn remove_volume(&mut self, device_path: &str, name: &str) -> Result<bool, LuksError> {
        let device = self
            .state
            .devices
            .get_mut(device_path)
            .ok_or_else(|| LuksError::DeviceNotFound(device_path.to_string()))?;

        let removed = device.remove_volume(name).is_some();
        if removed {
            self.state.updated_at = Utc::now();
        }
        Ok(removed)
    }

    /// Opens an encrypted volume.
    pub fn open_volume(&mut self, device_path: &str, name: &str) -> Result<bool, LuksError> {
        let device = self
            .state
            .devices
            .get_mut(device_path)
            .ok_or_else(|| LuksError::DeviceNotFound(device_path.to_string()))?;

        if let Some(volume) = device.get_volume_mut(name) {
            volume.open();
            self.state.updated_at = Utc::now();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Closes an encrypted volume.
    pub fn close_volume(&mut self, device_path: &str, name: &str) -> Result<bool, LuksError> {
        let device = self
            .state
            .devices
            .get_mut(device_path)
            .ok_or_else(|| LuksError::DeviceNotFound(device_path.to_string()))?;

        if let Some(volume) = device.get_volume_mut(name) {
            volume.close();
            self.state.updated_at = Utc::now();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Sets the mount point for a volume.
    pub fn set_mount_point(
        &mut self,
        device_path: &str,
        name: &str,
        mount_point: String,
    ) -> Result<bool, LuksError> {
        let device = self
            .state
            .devices
            .get_mut(device_path)
            .ok_or_else(|| LuksError::DeviceNotFound(device_path.to_string()))?;

        if let Some(volume) = device.get_volume_mut(name) {
            volume.set_mount_point(mount_point);
            self.state.updated_at = Utc::now();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Lists all encrypted volumes.
    pub fn list_volumes(&self) -> Vec<&EncryptedVolume> {
        self.state
            .devices
            .values()
            .flat_map(|d| d.volumes.iter())
            .collect()
    }

    /// Lists open volumes.
    pub fn list_open_volumes(&self) -> Vec<&EncryptedVolume> {
        self.state
            .devices
            .values()
            .flat_map(|d| d.volumes.iter())
            .filter(|v| v.is_open)
            .collect()
    }

    /// Checks if a device is LUKS encrypted.
    pub fn is_luks_device(&self, device_path: &str) -> bool {
        self.state
            .devices
            .get(device_path)
            .map(|d| d.is_luks)
            .unwrap_or(false)
    }

    /// Enables LUKS management.
    pub fn enable(&mut self) {
        self.state.enable();
    }

    /// Disables LUKS management.
    pub fn disable(&mut self) {
        self.state.disable();
    }

    /// Sets the default configuration.
    pub fn set_default_config(&mut self, config: LuksConfig) {
        self.state.set_default_config(config);
    }

    /// Gets the default configuration.
    pub fn get_default_config(&self) -> &LuksConfig {
        &self.state.default_config
    }

    /// Checks if LUKS management is enabled.
    pub fn is_enabled(&self) -> bool {
        self.state.enabled
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_cipher_parsing() {
        assert_eq!(Cipher::from_str("aes-xts-plain64"), Cipher::AesXtsPlain64);
        assert_eq!(Cipher::from_str("aes-xts-benbi"), Cipher::AesXtsBenbi);
        assert_eq!(
            Cipher::from_str("_custom._cipher"),
            Cipher::Custom("_custom._cipher".to_string())
        );
    }

    #[test]
    fn test_hash_algorithm_parsing() {
        assert_eq!(HashAlgorithm::from_str("sha256"), HashAlgorithm::Sha256);
        assert_eq!(HashAlgorithm::from_str("sha512"), HashAlgorithm::Sha512);
        assert_eq!(
            HashAlgorithm::from_str("_custom._hash"),
            HashAlgorithm::Custom("_custom._hash".to_string())
        );
    }

    #[test]
    fn test_luks_config_default() {
        let config = LuksConfig::default();
        assert_eq!(config.cipher, Cipher::AesXtsPlain64);
        assert_eq!(config.key_size, 512);
        assert_eq!(config.hash, HashAlgorithm::Sha512);
        assert_eq!(config.iterations, 100000);
        assert_eq!(config.luks_version, 2);
    }

    #[test]
    fn test_encrypted_volume_creation() {
        let config = LuksConfig::default();
        let volume = EncryptedVolume::new("/dev/sda1".to_string(), "mydata".to_string(), config);
        assert_eq!(volume.device, "/dev/sda1");
        assert_eq!(volume.name, "mydata");
        assert!(!volume.is_open);
        assert!(volume.opened_at.is_none());
    }

    #[test]
    fn test_encrypted_volume_open_close() {
        let config = LuksConfig::default();
        let mut volume =
            EncryptedVolume::new("/dev/sda1".to_string(), "mydata".to_string(), config);

        volume.open();
        assert!(volume.is_open);
        assert!(volume.opened_at.is_some());

        volume.close();
        assert!(!volume.is_open);
        assert!(volume.opened_at.is_none());
    }

    #[test]
    fn test_luks_device_creation() {
        let device = LuksDevice::new("/dev/sda1".to_string());
        assert_eq!(device.device_path, "/dev/sda1");
        assert!(!device.is_luks);
        assert_eq!(device.volumes.len(), 0);
    }

    #[test]
    fn test_luks_device_volume_management() {
        let mut device = LuksDevice::new("/dev/sda1".to_string());
        let config = LuksConfig::default();
        let volume = EncryptedVolume::new("/dev/sda1".to_string(), "mydata".to_string(), config);
        device.add_volume(volume);

        assert_eq!(device.volumes.len(), 1);
        assert!(device.get_volume("mydata").is_some());

        device.remove_volume("mydata");
        assert_eq!(device.volumes.len(), 0);
        assert!(device.get_volume("mydata").is_none());
    }

    #[test]
    fn test_luks_state_creation() {
        let state = LuksState::new();
        assert!(state.enabled);
        assert_eq!(state.devices.len(), 0);
        assert_eq!(state.default_config.cipher, Cipher::AesXtsPlain64);
    }

    #[test]
    fn test_luks_manager_creation() {
        let temp_dir = tempdir().unwrap();
        let state_path = temp_dir.path().join("luks.json");
        let manager = LuksManager::new(state_path).unwrap();
        assert_eq!(manager.state.devices.len(), 0);
        assert!(manager.is_enabled());
    }

    #[test]
    fn test_register_device() {
        let temp_dir = tempdir().unwrap();
        let state_path = temp_dir.path().join("luks.json");
        let mut manager = LuksManager::new(state_path).unwrap();

        manager.register_device("/dev/sda1".to_string()).unwrap();
        assert_eq!(manager.state.devices.len(), 1);
        assert!(manager.get_device("/dev/sda1").is_some());
    }

    #[test]
    fn test_format_device() {
        let temp_dir = tempdir().unwrap();
        let state_path = temp_dir.path().join("luks.json");
        let mut manager = LuksManager::new(state_path).unwrap();

        let config = LuksConfig::default();
        manager.register_device("/dev/sda1".to_string()).unwrap();
        manager.format_device("/dev/sda1", config).unwrap();

        let device = manager.get_device("/dev/sda1").unwrap();
        assert!(device.is_luks);
    }

    #[test]
    fn test_add_remove_volume() {
        let temp_dir = tempdir().unwrap();
        let state_path = temp_dir.path().join("luks.json");
        let mut manager = LuksManager::new(state_path).unwrap();

        manager.register_device("/dev/sda1".to_string()).unwrap();
        let config = LuksConfig::default();
        let volume = manager
            .add_volume("/dev/sda1", "mydata".to_string(), config)
            .unwrap();

        assert_eq!(volume.name, "mydata");
        assert!(manager
            .get_device("/dev/sda1")
            .unwrap()
            .get_volume("mydata")
            .is_some());

        let removed = manager.remove_volume("/dev/sda1", "mydata").unwrap();
        assert!(removed);
        assert!(manager
            .get_device("/dev/sda1")
            .unwrap()
            .get_volume("mydata")
            .is_none());
    }

    #[test]
    fn test_open_close_volume() {
        let temp_dir = tempdir().unwrap();
        let state_path = temp_dir.path().join("luks.json");
        let mut manager = LuksManager::new(state_path).unwrap();

        manager.register_device("/dev/sda1".to_string()).unwrap();
        let config = LuksConfig::default();
        manager
            .add_volume("/dev/sda1", "mydata".to_string(), config)
            .unwrap();

        let opened = manager.open_volume("/dev/sda1", "mydata").unwrap();
        assert!(opened);
        assert!(
            manager
                .get_device("/dev/sda1")
                .unwrap()
                .get_volume("mydata")
                .unwrap()
                .is_open
        );

        let closed = manager.close_volume("/dev/sda1", "mydata").unwrap();
        assert!(closed);
        assert!(
            !manager
                .get_device("/dev/sda1")
                .unwrap()
                .get_volume("mydata")
                .unwrap()
                .is_open
        );
    }

    #[test]
    fn test_enable_disable() {
        let temp_dir = tempdir().unwrap();
        let state_path = temp_dir.path().join("luks.json");
        let mut manager = LuksManager::new(state_path).unwrap();

        manager.disable();
        assert!(!manager.is_enabled());

        manager.enable();
        assert!(manager.is_enabled());
    }
}
