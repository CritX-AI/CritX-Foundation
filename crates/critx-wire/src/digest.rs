use std::{fmt, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use sha2::{Digest as ShaDigest, Sha256};

use crate::WireError;

const PREFIX: &str = "sha256:";
const HEX_LENGTH: usize = 64;

/// A canonical SHA-256 digest rendered as `sha256:<64 lowercase hex>`.
///
/// The validated textual form is retained so `as_str`, [`Display`](std::fmt::Display), and serde
/// serialization all emit the same bytes without a second formatting policy.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Digest(String);

impl Digest {
    /// Construct a digest from the exact wire representation.
    ///
    /// # Errors
    /// The digest is not a `sha256:` prefix followed by lowercase hexadecimal.
    pub fn parse(value: &str) -> Result<Self, WireError> {
        if !value.strip_prefix(PREFIX).is_some_and(valid_hex) {
            return Err(WireError::InvalidDigest {
                value: value.to_owned(),
            });
        }
        Ok(Self(value.to_owned()))
    }

    /// Compute a canonical SHA-256 digest over `bytes`.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let digest = Sha256::digest(bytes);
        Self(encode_hex(&digest, PREFIX))
    }

    /// Hash a stream without retaining its contents in memory.
    ///
    /// # Errors
    /// The reader encounters an I/O error or reports more bytes than its buffer holds.
    pub fn from_reader(mut reader: impl std::io::Read) -> std::io::Result<Self> {
        let mut hash = Sha256::new();
        let mut buffer = [0_u8; 8192];
        loop {
            let count = reader.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            let chunk = buffer.get(..count).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "reader reported more bytes than the buffer holds",
                )
            })?;
            hash.update(chunk);
        }
        Ok(Self(encode_hex(&hash.finalize(), PREFIX)))
    }

    /// Return the canonical wire text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume the digest and return its canonical wire text.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

/// Compute a canonical [`Digest`] over `bytes`.
#[must_use]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn sha256_digest(bytes: &[u8]) -> Digest {
    Digest::from_bytes(bytes)
}

impl FromStr for Digest {
    type Err = WireError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl TryFrom<&str> for Digest {
    type Error = WireError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for Digest {
    type Error = WireError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.strip_prefix(PREFIX).is_some_and(valid_hex) {
            Ok(Self(value))
        } else {
            Err(WireError::InvalidDigest { value })
        }
    }
}

impl AsRef<str> for Digest {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("Digest").field(&self.0).finish()
    }
}

impl Serialize for Digest {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::try_from(value).map_err(de::Error::custom)
    }
}
/// A raw SHA-256 digest rendered as 64 lowercase hexadecimal characters.
///
/// Use this type for fields that specify bare hexadecimal and [`Digest`]
/// for fields that specify the `sha256:` prefix.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Sha256Hex(String);

impl Sha256Hex {
    /// Parse one exact unprefixed SHA-256 value.
    ///
    /// # Errors
    /// The digest is not 64 lowercase hexadecimal digits.
    pub fn parse(value: &str) -> Result<Self, WireError> {
        if !valid_hex(value) {
            return Err(WireError::InvalidSha256Hex {
                value: value.to_owned(),
            });
        }
        Ok(Self(value.to_owned()))
    }

    /// Compute the unprefixed SHA-256 value for `bytes`.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let digest = Sha256::digest(bytes);
        Self(encode_hex(&digest, ""))
    }

    /// Return the exact unprefixed wire representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Convert this same SHA-256 value to the prefixed artifact representation.
    /// This neither hashes new bytes nor canonicalizes an artifact.
    #[must_use]
    pub fn to_artifact_digest(&self) -> Digest {
        let mut value = String::with_capacity(PREFIX.len() + self.0.len());
        value.push_str(PREFIX);
        value.push_str(self.as_str());
        Digest(value)
    }

    /// Consume this value into its wire representation.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

/// Compute an unprefixed SHA-256 digest over `bytes`.
#[must_use]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn sha256_hex(bytes: &[u8]) -> Sha256Hex {
    Sha256Hex::from_bytes(bytes)
}

impl FromStr for Sha256Hex {
    type Err = WireError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl TryFrom<&str> for Sha256Hex {
    type Error = WireError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for Sha256Hex {
    type Error = WireError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if valid_hex(&value) {
            Ok(Self(value))
        } else {
            Err(WireError::InvalidSha256Hex { value })
        }
    }
}

impl AsRef<str> for Sha256Hex {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for Sha256Hex {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl fmt::Debug for Sha256Hex {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("Sha256Hex").field(&self.0).finish()
    }
}

impl Serialize for Sha256Hex {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Sha256Hex {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::try_from(value).map_err(de::Error::custom)
    }
}

fn valid_hex(value: &str) -> bool {
    value.len() == HEX_LENGTH
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the masked and shifted nibbles are in the 16-byte hex alphabet"
)]
fn encode_hex(bytes: &[u8], prefix: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(prefix.len() + bytes.len() * 2);
    output.push_str(prefix);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}
