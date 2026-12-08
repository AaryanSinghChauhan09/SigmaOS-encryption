extern crate alloc;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Encryption manager for encryption and decryption operations
/// SigmaOS-native component
#[derive(Debug, Clone)]
pub struct EncryptionManager {
    volumes: Vec<EncryptedVolume>,
    keys: Vec<EncryptionKey>,
}

/// An encrypted volume
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct EncryptedVolume {
    id: String,
    name: String,
    device_path: String,
    cipher: CipherAlgorithm,
    state: VolumeState,
    key_id: Option<String>,
}

/// Encryption key
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct EncryptionKey {
    id: String,
    name: String,
    key_type: KeyType,
    algorithm: CipherAlgorithm,
    key_size_bits: u32,
}

/// Cipher algorithm
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum CipherAlgorithm {
    /// AES-256 in XTS mode (disk encryption).
    Aes256,
    /// AES-128 in XTS mode (disk encryption).
    Aes128,
    /// ChaCha20 stream cipher.
    ChaCha20,
    /// Twofish block cipher.
    Twofish,
    /// Serpent block cipher.
    Serpent,
}

/// Key type
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum KeyType {
    /// Key derived from a user passphrase.
    Passphrase,
    /// Key loaded from a key file on disk.
    KeyFile,
    /// Key held in a hardware/token device.
    Token,
}

/// Volume state
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum VolumeState {
    /// Volume is locked; data inaccessible.
    Locked,
    /// Volume is unlocked but not mounted/active.
    Unlocked,
    /// Volume is unlocked and active.
    Active,
    /// Volume is deactivated.
    Inactive,
}

impl EncryptedVolume {
    /// Volume id.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Current state.
    pub fn state(&self) -> VolumeState {
        self.state
    }

    /// Bound key id, if unlocked with one.
    pub fn key_id(&self) -> Option<&str> {
        self.key_id.as_deref()
    }

    /// Volume name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Backing device path.
    pub fn device_path(&self) -> &str {
        &self.device_path
    }

    /// Cipher algorithm protecting the volume.
    pub fn cipher(&self) -> CipherAlgorithm {
        self.cipher
    }
}

impl EncryptionKey {
    /// Key id.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Key name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Key type.
    pub fn key_type(&self) -> KeyType {
        self.key_type
    }

    /// Cipher algorithm the key is used with.
    pub fn algorithm(&self) -> CipherAlgorithm {
        self.algorithm
    }

    /// Key size in bits.
    pub fn key_size_bits(&self) -> u32 {
        self.key_size_bits
    }
}

impl EncryptionManager {
    /// Create an empty manager.
    pub fn new() -> Self {
        Self {
            volumes: Vec::new(),
            keys: Vec::new(),
        }
    }

    /// Create an encryption key
    pub fn create_key(
        &mut self,
        id: String,
        name: String,
        key_type: KeyType,
        algorithm: CipherAlgorithm,
        key_size_bits: u32,
    ) -> Result<String, String> {
        if self.keys.iter().any(|k| k.id == id) {
            return Err(format!("Key with id {} already exists", id));
        }

        let key = EncryptionKey {
            id: id.clone(),
            name,
            key_type,
            algorithm,
            key_size_bits,
        };
        self.keys.push(key);
        Ok(id)
    }

    /// Remove an encryption key. Fails while any volume references it.
    pub fn remove_key(&mut self, id: &str) -> Result<(), String> {
        let pos = self
            .keys
            .iter()
            .position(|k| k.id == id)
            .ok_or_else(|| format!("Key with id {} not found", id))?;
        if self.volumes.iter().any(|v| v.key_id.as_deref() == Some(id)) {
            return Err(format!("Key {} is in use by a volume", id));
        }
        self.keys.remove(pos);
        Ok(())
    }

    /// Create an encrypted volume
    pub fn create_volume(
        &mut self,
        id: String,
        name: String,
        device_path: String,
        cipher: CipherAlgorithm,
        key_id: Option<String>,
    ) -> Result<String, String> {
        if self.volumes.iter().any(|v| v.id == id) {
            return Err(format!("Volume with id {} already exists", id));
        }

        let volume = EncryptedVolume {
            id: id.clone(),
            name,
            device_path,
            cipher,
            state: VolumeState::Locked,
            key_id,
        };
        self.volumes.push(volume);
        Ok(id)
    }

    /// Unlock a volume. The key must exist and the volume must be
    /// `Locked` or `Inactive` — unlocking an already-unlocked volume is
    /// an error (fail-fast state machine).
    pub fn unlock_volume(&mut self, id: &str, key_id: &str) -> Result<(), String> {
        if self.get_key(key_id).is_none() {
            return Err(format!("Key with id {} not found", key_id));
        }
        let volume = self
            .volumes
            .iter_mut()
            .find(|v| v.id == id)
            .ok_or_else(|| format!("Volume with id {} not found", id))?;
        match volume.state {
            VolumeState::Locked | VolumeState::Inactive => {}
            other => return Err(format!("Cannot unlock volume in state {:?}", other)),
        }
        volume.state = VolumeState::Unlocked;
        volume.key_id = Some(key_id.to_string());
        Ok(())
    }

    /// Lock a volume. Allowed from any non-locked state.
    pub fn lock_volume(&mut self, id: &str) -> Result<(), String> {
        let volume = self
            .volumes
            .iter_mut()
            .find(|v| v.id == id)
            .ok_or_else(|| format!("Volume with id {} not found", id))?;
        if volume.state == VolumeState::Locked {
            return Err(format!("Volume {} already locked", id));
        }
        volume.state = VolumeState::Locked;
        volume.key_id = None;
        Ok(())
    }

    /// Activate a volume. Requires the volume to be `Unlocked`.
    pub fn activate_volume(&mut self, id: &str) -> Result<(), String> {
        let volume = self
            .volumes
            .iter_mut()
            .find(|v| v.id == id)
            .ok_or_else(|| format!("Volume with id {} not found", id))?;
        if volume.state != VolumeState::Unlocked {
            return Err(format!(
                "Cannot activate volume in state {:?}",
                volume.state
            ));
        }
        volume.state = VolumeState::Active;
        Ok(())
    }

    /// Deactivate a volume. Requires the volume to be `Active`.
    pub fn deactivate_volume(&mut self, id: &str) -> Result<(), String> {
        let volume = self
            .volumes
            .iter_mut()
            .find(|v| v.id == id)
            .ok_or_else(|| format!("Volume with id {} not found", id))?;
        if volume.state != VolumeState::Active {
            return Err(format!(
                "Cannot deactivate volume in state {:?}",
                volume.state
            ));
        }
        volume.state = VolumeState::Inactive;
        Ok(())
    }

    /// Remove a volume. Only `Locked` volumes may be removed.
    pub fn remove_volume(&mut self, id: &str) -> Result<(), String> {
        let pos = self
            .volumes
            .iter()
            .position(|v| v.id == id)
            .ok_or_else(|| format!("Volume with id {} not found", id))?;
        if self.volumes[pos].state != VolumeState::Locked {
            return Err(format!(
                "Cannot remove volume in state {:?}",
                self.volumes[pos].state
            ));
        }
        self.volumes.remove(pos);
        Ok(())
    }

    /// Get all volumes
    pub fn get_volumes(&self) -> &[EncryptedVolume] {
        &self.volumes
    }

    /// Get unlocked volumes
    pub fn get_unlocked_volumes(&self) -> Vec<&EncryptedVolume> {
        self.volumes
            .iter()
            .filter(|v| v.state == VolumeState::Unlocked || v.state == VolumeState::Active)
            .collect()
    }

    /// Get volume by ID
    pub fn get_volume(&self, id: &str) -> Option<&EncryptedVolume> {
        self.volumes.iter().find(|v| v.id == id)
    }

    /// Get all keys
    pub fn get_keys(&self) -> &[EncryptionKey] {
        &self.keys
    }

    /// Get key by ID
    pub fn get_key(&self, id: &str) -> Option<&EncryptionKey> {
        self.keys.iter().find(|k| k.id == id)
    }

    /// Persist volumes + keys as JSON.
    pub fn save(&self, path: &std::path::Path) -> Result<(), String> {
        #[derive(serde::Serialize)]
        struct Dump<'a> {
            volumes: &'a [EncryptedVolume],
            keys: &'a [EncryptionKey],
        }
        let dump = Dump {
            volumes: &self.volumes,
            keys: &self.keys,
        };
        let json = serde_json::to_string_pretty(&dump).map_err(|e| e.to_string())?;
        std::fs::write(path, json).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Load volumes + keys saved by [`Self::save`]. Missing file → empty.
    pub fn load(path: &std::path::Path) -> Result<Self, String> {
        #[derive(serde::Deserialize)]
        struct Dump {
            #[serde(default)]
            volumes: Vec<EncryptedVolume>,
            #[serde(default)]
            keys: Vec<EncryptionKey>,
        }
        if !path.is_file() {
            return Ok(Self::new());
        }
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let d: Dump =
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Self {
            volumes: d.volumes,
            keys: d.keys,
        })
    }
}

impl Default for EncryptionManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_key() {
        let mut manager = EncryptionManager::new();
        let result = manager.create_key(
            "key1".to_string(),
            "Main Key".to_string(),
            KeyType::Passphrase,
            CipherAlgorithm::Aes256,
            256,
        );
        assert!(result.is_ok());
        assert_eq!(manager.get_keys().len(), 1);
    }

    #[test]
    fn test_duplicate_key() {
        let mut manager = EncryptionManager::new();
        manager
            .create_key(
                "key1".to_string(),
                "Main Key".to_string(),
                KeyType::Passphrase,
                CipherAlgorithm::Aes256,
                256,
            )
            .unwrap();
        let result = manager.create_key(
            "key1".to_string(),
            "Other Key".to_string(),
            KeyType::KeyFile,
            CipherAlgorithm::ChaCha20,
            256,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_create_volume() {
        let mut manager = EncryptionManager::new();
        let result = manager.create_volume(
            "vol1".to_string(),
            "Main Volume".to_string(),
            "/dev/sda1".to_string(),
            CipherAlgorithm::Aes256,
            None,
        );
        assert!(result.is_ok());
        assert_eq!(manager.get_volumes().len(), 1);
    }

    #[test]
    fn test_unlock_lock_volume() {
        let mut manager = EncryptionManager::new();
        manager
            .create_key(
                "key1".to_string(),
                "Main Key".to_string(),
                KeyType::Passphrase,
                CipherAlgorithm::Aes256,
                256,
            )
            .unwrap();
        manager
            .create_volume(
                "vol1".to_string(),
                "Main Volume".to_string(),
                "/dev/sda1".to_string(),
                CipherAlgorithm::Aes256,
                None,
            )
            .unwrap();

        manager.unlock_volume("vol1", "key1").unwrap();
        assert_eq!(
            manager.get_volume("vol1").unwrap().state,
            VolumeState::Unlocked
        );

        manager.lock_volume("vol1").unwrap();
        assert_eq!(
            manager.get_volume("vol1").unwrap().state,
            VolumeState::Locked
        );
    }

    #[test]
    fn test_activate_deactivate_volume() {
        let mut manager = EncryptionManager::new();
        manager
            .create_key(
                "key1".to_string(),
                "Main Key".to_string(),
                KeyType::Passphrase,
                CipherAlgorithm::Aes256,
                256,
            )
            .unwrap();
        manager
            .create_volume(
                "vol1".to_string(),
                "Main Volume".to_string(),
                "/dev/sda1".to_string(),
                CipherAlgorithm::Aes256,
                None,
            )
            .unwrap();

        manager.unlock_volume("vol1", "key1").unwrap();
        manager.activate_volume("vol1").unwrap();
        assert_eq!(
            manager.get_volume("vol1").unwrap().state,
            VolumeState::Active
        );

        manager.deactivate_volume("vol1").unwrap();
        assert_eq!(
            manager.get_volume("vol1").unwrap().state,
            VolumeState::Inactive
        );
    }

    #[test]
    fn test_invalid_transitions_rejected() {
        let mut manager = EncryptionManager::new();
        manager
            .create_volume(
                "vol1".to_string(),
                "V".to_string(),
                "/dev/sda1".to_string(),
                CipherAlgorithm::Aes256,
                None,
            )
            .unwrap();
        // locked volume cannot activate
        assert!(manager.activate_volume("vol1").is_err());
        // unknown key cannot unlock
        assert!(manager.unlock_volume("vol1", "ghost").is_err());
        // unlocked volume cannot be removed
        manager
            .create_key(
                "k".to_string(),
                "K".to_string(),
                KeyType::Token,
                CipherAlgorithm::ChaCha20,
                256,
            )
            .unwrap();
        manager.unlock_volume("vol1", "k").unwrap();
        assert!(manager.remove_volume("vol1").is_err());
        // in-use key cannot be removed
        assert!(manager.remove_key("k").is_err());
        // double unlock rejected
        assert!(manager.unlock_volume("vol1", "k").is_err());
        // deactivate requires Active
        assert!(manager.deactivate_volume("vol1").is_err());
    }
}
