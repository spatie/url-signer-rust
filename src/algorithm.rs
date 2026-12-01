//! Signature algorithms for normalized URLs and expiration values.

use hmac::{Hmac, KeyInit, Mac};
use md5::Digest;

/// Signature generation for built-in and custom signers.
///
/// Implementations must return the exact text stored in the URL. The signer handles
/// query normalization, expiration checks and constant-time text comparison.
pub trait SignatureAlgorithm {
    /// Signs the normalized URL and the original expiration text with the given key.
    fn create_signature(&self, url: &str, expiration: &str, key: &str) -> String;
}

/// HMAC-SHA256, the recommended algorithm and the default signer.
#[derive(Debug, Default, Clone, Copy)]
pub struct Sha256;

impl SignatureAlgorithm for Sha256 {
    fn create_signature(&self, url: &str, expiration: &str, key: &str) -> String {
        // HMAC accepts keys of every length, including an empty per-call override.
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key.as_bytes())
            .unwrap_or_else(|_| unreachable!("HMAC accepts every key length"));
        mac.update(url.as_bytes());
        mac.update(b"::");
        mac.update(expiration.as_bytes());
        hex(&mac.finalize().into_bytes())
    }
}

/// Legacy MD5 concatenation for compatibility with existing links.
///
/// Do not use this for new links. Use [`Sha256`] instead.
#[derive(Debug, Default, Clone, Copy)]
pub struct Md5;

impl SignatureAlgorithm for Md5 {
    fn create_signature(&self, url: &str, expiration: &str, key: &str) -> String {
        let mut digest = md5::Md5::new();
        digest.update(url.as_bytes());
        digest.update(b"::");
        digest.update(expiration.as_bytes());
        digest.update(b"::");
        digest.update(key.as_bytes());
        hex(&digest.finalize())
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|byte| {
            [
                DIGITS[(byte >> 4) as usize] as char,
                DIGITS[(byte & 15) as usize] as char,
            ]
        })
        .collect()
}
