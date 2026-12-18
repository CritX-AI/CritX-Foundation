//! Value types shared by packet readers.
use crate::Digest;

macro_rules! vocabulary {
    ($(#[$meta:meta])* $name:ident { $($(#[$inner:meta])* $variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name { $($(#[$inner])* $variant),+ }

        #[cfg_attr(test, expect(dead_code_pub_in_binary, unused_attributes, reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"))]
        impl $name {
            /// Every word of the closed vocabulary, in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The word as the shapes spell it.
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }

            /// The word with this exact spelling, if the vocabulary has it.
            pub fn parse(text: &str) -> Option<Self> {
                match text { $($text => Some(Self::$variant),)+ _ => None }
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str(self.as_str())
            }
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }
    };
}
pub(crate) use vocabulary;

vocabulary! {
    /// How far relations are checked.
    #[cfg_attr(test, expect(dead_code_pub_in_binary, unused_attributes, reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"))]
    Level {
        Declared => "declared",
        Content => "content",
    }
}

/// `{bytes, sha256}`: exact raw bytes without an identity of their own.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct ByteBinding {
    pub bytes: u64,
    pub sha256: Digest,
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl ByteBinding {
    /// The binding of the bytes as supplied.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes.len() as u64,
            sha256: Digest::from_bytes(bytes),
        }
    }
}

/// A reader catalog, a plan or a set of trust pins, bound by the operator.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct ContractBinding {
    pub id: String,
    pub bytes: u64,
    pub sha256: Digest,
}
