//! Existing Mailbridge RSA keys are imported at their original size. The
//! AWS-LC EVP implementation performs all ASN.1 and RSA operations, including
//! private-operation blinding and OAEP decoding. Setup generates 2048-bit keys.

use aws_lc_sys as ffi;
use std::{
    ffi::c_long,
    ptr::{self, NonNull},
};
use zeroize::Zeroizing;

/// A key could not be imported or its authenticated decryption failed.
/// Native parser or padding diagnostics are never exposed to a sender.
#[derive(Debug, thiserror::Error)]
#[error("invalid RSA key or encrypted input")]
pub struct KeyError;

struct Pkey(NonNull<ffi::EVP_PKEY>);
impl Drop for Pkey {
    fn drop(&mut self) {
        // SAFETY: This wrapper owns exactly one EVP_PKEY reference.
        unsafe { ffi::EVP_PKEY_free(self.0.as_ptr()) }
    }
}
// SAFETY: This owned EVP key never mutates after import and is freed only
// when no borrowed operation remains. AWS-LC supports concurrent RSA private
// operations with separate per-operation contexts (as in aws-lc-rs).
unsafe impl Send for Pkey {}
// SAFETY: Export only reads the key. Decryption uses a distinct EVP_PKEY_CTX
// per invocation; AWS-LC synchronizes its internal RSA blinding cache.
unsafe impl Sync for Pkey {}

/// An imported RSA private key that supports RSA-OAEP with SHA-256.
pub struct PrivateKey(Pkey);

impl Pkey {
    fn import(tag: &str, der: &[u8]) -> Result<Self, KeyError> {
        let len = c_long::try_from(der.len()).map_err(|_| KeyError)?;
        let mut cursor = der.as_ptr();
        // SAFETY: The d2i functions read at most len bytes of DER and advance
        // a local cursor. Their null output arguments request newly owned objects.
        let raw = unsafe {
            match tag {
                "PRIVATE KEY" | "RSA PRIVATE KEY" => {
                    ffi::d2i_AutoPrivateKey(ptr::null_mut(), &mut cursor, len)
                }
                "PUBLIC KEY" => ffi::d2i_PUBKEY(ptr::null_mut(), &mut cursor, len),
                "RSA PUBLIC KEY" => {
                    ffi::d2i_PublicKey(ffi::EVP_PKEY_RSA, ptr::null_mut(), &mut cursor, len)
                }
                "CERTIFICATE" => {
                    let cert = NonNull::new(ffi::d2i_X509(ptr::null_mut(), &mut cursor, len))
                        .ok_or(KeyError)?;
                    // X509_get_pubkey returns an independently referenced key.
                    let key = ffi::X509_get_pubkey(cert.as_ptr());
                    ffi::X509_free(cert.as_ptr());
                    key
                }
                _ => return Err(KeyError),
            }
        };
        let key = Self(NonNull::new(raw).ok_or(KeyError)?);
        // SAFETY: The parser returned a valid live EVP_PKEY. RSA-PSS and other
        // algorithms do not implement the stored Mailbridge wrapping contract.
        if unsafe { ffi::EVP_PKEY_id(key.0.as_ptr()) } != ffi::EVP_PKEY_RSA {
            return Err(KeyError);
        }
        Ok(key)
    }

    fn public_pem(&self) -> Result<String, KeyError> {
        // SAFETY: With no output pointer i2d_PUBKEY computes the encoded
        // size without writing. The same immutable key is encoded below.
        let size = unsafe { ffi::i2d_PUBKEY(self.0.as_ptr(), ptr::null_mut()) };
        if size <= 0 {
            return Err(KeyError);
        }
        let mut output = vec![0; size as usize];
        let mut cursor = output.as_mut_ptr();
        // SAFETY: output contains exactly the queried number of writable bytes.
        if unsafe { ffi::i2d_PUBKEY(self.0.as_ptr(), &mut cursor) } != size {
            return Err(KeyError);
        }
        Ok(pem::encode_config(
            &pem::Pem::new("PUBLIC KEY", output),
            pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF),
        ))
    }
}

struct Context(NonNull<ffi::EVP_PKEY_CTX>);
impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: This wrapper owns the newly allocated EVP context.
        unsafe {
            ffi::EVP_PKEY_CTX_free(self.0.as_ptr());
        }
    }
}
impl PrivateKey {
    /// Import an unencrypted PEM PKCS#8 or PKCS#1 RSA private key.
    pub fn from_pem(bytes: &[u8]) -> Result<Self, KeyError> {
        let parsed = pem::parse(bytes).map_err(|_| KeyError)?;
        let private = matches!(parsed.tag(), "PRIVATE KEY" | "RSA PRIVATE KEY");
        let der = Zeroizing::new(parsed.into_contents());
        if !private {
            return Err(KeyError);
        }
        Pkey::import("PRIVATE KEY", &der).map(Self)
    }

    /// Export the canonical SubjectPublicKeyInfo PEM for the Worker.
    pub fn public_pem(&self) -> Result<String, KeyError> {
        self.0.public_pem()
    }

    /// Decrypt an empty-label OAEP message with SHA-256 for both digest and MGF1.
    pub fn decrypt_oaep_sha256(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        // SAFETY: self owns a live immutable RSA key throughout this call.
        // Each caller receives a fresh context with its own operation settings.
        let ctx = Context(
            NonNull::new(unsafe { ffi::EVP_PKEY_CTX_new(self.0.0.as_ptr(), ptr::null_mut()) })
                .ok_or(KeyError)?,
        );
        let c = ctx.0.as_ptr();
        // SAFETY: c is exclusively owned and has not previously been used.
        // EVP_sha256 returns a static AWS-LC algorithm descriptor.
        let ok = unsafe {
            ffi::EVP_PKEY_decrypt_init(c) > 0
                && ffi::EVP_PKEY_CTX_set_rsa_padding(c, ffi::RSA_PKCS1_OAEP_PADDING) > 0
                && ffi::EVP_PKEY_CTX_set_rsa_oaep_md(c, ffi::EVP_sha256()) > 0
                && ffi::EVP_PKEY_CTX_set_rsa_mgf1_md(c, ffi::EVP_sha256()) > 0
        };
        if !ok {
            return Err(KeyError);
        }
        // SAFETY: EVP_PKEY_size returns the maximum RSA output buffer size.
        let size = unsafe { ffi::EVP_PKEY_size(self.0.0.as_ptr()) };
        if size <= 0 {
            return Err(KeyError);
        }
        let mut plaintext = Zeroizing::new(vec![0; size as usize]);
        let mut len = plaintext.len();
        // SAFETY: len specifies the writable buffer capacity. The ciphertext
        // slice remains valid and distinct from the output for the entire call.
        let result = unsafe {
            ffi::EVP_PKEY_decrypt(
                c,
                plaintext.as_mut_ptr(),
                &mut len,
                ciphertext.as_ptr(),
                ciphertext.len(),
            )
        };
        if result <= 0 {
            return Err(KeyError);
        }
        plaintext.truncate(len);
        Ok(plaintext)
    }
}

/// Normalize a PEM RSA public key (SPKI or PKCS#1), private key or certificate
/// to public-only SPKI PEM, matching Node's createPublicKey import formats.
pub fn normalize_public_pem(bytes: &[u8]) -> Result<String, KeyError> {
    let parsed = pem::parse(bytes).map_err(|_| KeyError)?;
    let tag = parsed.tag().to_owned();
    let der = Zeroizing::new(parsed.into_contents());
    Pkey::import(&tag, &der)?.public_pem()
}
