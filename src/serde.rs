use serde::{Deserialize, Deserializer, Serializer, de::Error};

pub mod base64_bytes {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    use super::*;

    pub fn serialize<S>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD.encode(value))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = String::deserialize(deserializer)?;
        STANDARD
            .decode(encoded)
            .map_err(|err| D::Error::custom(format!("invalid base64 bytes: {err}")))
    }
}

pub mod base64_bytes_12 {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    use super::*;

    pub fn serialize<S>(value: &[u8; 12], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD.encode(value))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 12], D::Error>
    where
        D: Deserializer<'de>,
    {
        let bytes = base64_bytes::deserialize(deserializer)?;
        bytes.try_into().map_err(|bytes: Vec<u8>| {
            D::Error::custom(format!("expected 12 bytes, got {}", bytes.len()))
        })
    }
}

pub mod base64_bytes_32 {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    use super::*;

    pub fn serialize<S>(value: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD.encode(value))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let bytes = base64_bytes::deserialize(deserializer)?;
        bytes.try_into().map_err(|bytes: Vec<u8>| {
            D::Error::custom(format!("expected 32 bytes, got {}", bytes.len()))
        })
    }
}
