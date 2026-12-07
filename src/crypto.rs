use std::{mem, str::Utf8Error};

use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit, OsRng},
};
use anyhow::{Context, Result, bail};
use hkdf::Hkdf;
use rand_core::RngCore;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::protocol::server::EncryptedMessage;

#[derive(Clone)]
pub struct KeyPair {
    private: StaticSecret,
    public: PublicKey,
}

impl KeyPair {
    pub fn generate() -> Self {
        let private = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&private);
        Self { private, public }
    }

    pub fn from_private_bytes(bytes: [u8; 32]) -> Self {
        let private = StaticSecret::from(bytes);
        let public = PublicKey::from(&private);
        Self { private, public }
    }

    pub fn private_bytes(&self) -> &[u8; 32] {
        self.private.as_bytes()
    }

    pub fn public_bytes(&self) -> &[u8; 32] {
        self.public.as_bytes()
    }

    pub fn public_key_fingerprint(&self) -> String {
        public_key_fingerprint(self.public_bytes())
    }

    pub fn shared_key(&self, peer_public: &[u8; 32]) -> Result<SharedKey> {
        let peer = PublicKey::from(*peer_public);
        let shared = self.private.diffie_hellman(&peer);
        let hk = Hkdf::<Sha256>::new(Some(b"secret-query v1"), shared.as_bytes());
        let mut key = [0_u8; 32];
        hk.expand(b"unix-socket aead", &mut key)
            .map_err(|_| anyhow::anyhow!("failed to derive session key"))?;
        Ok(SharedKey(key))
    }
}

pub fn public_key_fingerprint(public_key: &[u8; 32]) -> String {
    format!("SHA256:{}", hex::encode(Sha256::digest(public_key)))
}

#[derive(Debug, Clone)]
pub struct SharedKey([u8; 32]);

impl Drop for SharedKey {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

impl SharedKey {
    pub fn encrypt<T: Serialize>(&self, value: &T) -> Result<EncryptedMessage> {
        let plaintext =
            serde_json::to_string(value).context("failed to serialize encrypted payload")?;

        tracing::trace!("to be encrypted plaintext: {plaintext}");

        let mut nonce = [0_u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.0));
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext.as_ref())
            .map_err(|_| anyhow::anyhow!("failed to encrypt payload"))?;

        Ok(EncryptedMessage { nonce, ciphertext })
    }

    pub fn decrypt<T: DeserializeOwned>(&self, message: &EncryptedMessage) -> Result<T> {
        if message.nonce.len() != 12 {
            bail!("invalid nonce length");
        }

        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.0));
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&message.nonce),
                message.ciphertext.as_ref(),
            )
            .map_err(|_| anyhow::anyhow!("failed to decrypt payload"))?;

        tracing::trace!(
            "decrypted plaintext: {}",
            String::from_utf8_lossy(&plaintext)
        );

        serde_json::from_slice(&plaintext).context("failed to deserialize encrypted payload")
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[repr(transparent)]
pub struct Secret(#[serde(with = "crate::serde::base64_bytes")] Vec<u8>);

impl Secret {
    pub fn data(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

impl From<Vec<u8>> for Secret {
    fn from(value: Vec<u8>) -> Self {
        Self(value)
    }
}

#[repr(transparent)]
pub struct SecretString(String);

impl SecretString {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        let s = mem::take(&mut self.0);
        s.into_bytes().fill(0);
    }
}

impl TryFrom<Secret> for SecretString {
    type Error = Utf8Error;

    fn try_from(value: Secret) -> Result<Self, Self::Error> {
        let s = match String::from_utf8(value.0.clone()) {
            Ok(s) => s,
            Err(e) => {
                let err = e.utf8_error();
                e.into_bytes().fill(0);
                return Err(err);
            }
        };
        Ok(SecretString(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::PlainRequest;

    #[test]
    fn encrypted_round_trip() -> anyhow::Result<()> {
        let client = KeyPair::generate();
        let server = KeyPair::generate();
        let client_key = client.shared_key(server.public_bytes())?;
        let server_key = server.shared_key(client.public_bytes())?;

        let request = PlainRequest::Lookup {
            attributes: vec![("service".to_string(), "example".to_string())],
        };

        let encrypted = client_key.encrypt(&request)?;
        let decrypted: PlainRequest = server_key.decrypt(&encrypted)?;

        assert!(matches!(decrypted, PlainRequest::Lookup { .. }));
        Ok(())
    }

    #[test]
    fn public_key_fingerprint_is_stable() {
        let public_key = [7_u8; 32];

        assert_eq!(
            public_key_fingerprint(&public_key),
            "SHA256:4bb06f8e4e3a7715d201d573d0aa423762e55dabd61a2c02278fa56cc6d294e0"
        );
    }
}
