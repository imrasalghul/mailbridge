use crate::{Error, Result};
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::{
    aead, hkdf, hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde_json::Value;
use std::fmt::Write;

pub(crate) struct Crypto {
    master: [u8; 32],
    audit: hmac::Key,
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Error::Invalid("secure random source unavailable".into()))?;
    Ok(bytes)
}

// Node's Buffer accepts URL-safe and unpadded base64, skips non-alphabet bytes,
// and stops at the first '='. Some older configurations contain whitespace.
pub(crate) fn decode_base64(s: &str) -> Vec<u8> {
    let mut output = Vec::with_capacity(s.len() / 4 * 3);
    let (mut acc, mut bits) = (0u16, 0);
    for b in s.bytes() {
        let value = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => continue,
        };
        acc = (acc << 6) | u16::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((acc >> bits) as u8);
        }
    }
    output
}

fn derive(master: &[u8], salt: &[u8], info: &[u8]) -> Result<[u8; 32]> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, salt);
    let prk = salt.extract(master);
    let mut key = [0; 32];
    prk.expand(&[info], hkdf::HKDF_SHA256)
        .and_then(|key_material| key_material.fill(&mut key))
        .map_err(|_| Error::Invalid("queue key derivation failed".into()))?;
    Ok(key)
}

impl Crypto {
    pub(crate) fn new(encoded: &str) -> Result<Self> {
        if encoded.trim().is_empty() {
            return Err(Error::Invalid(
                "QUEUE_MASTER_KEY is required to protect queued mail at rest".into(),
            ));
        }
        let master: [u8; 32] = decode_base64(encoded).try_into().map_err(|_| {
            Error::Invalid("QUEUE_MASTER_KEY must be a base64-encoded 32-byte value".into())
        })?;
        let key = derive(&master, b"mailbridge-audit-salt", b"mailbridge-audit-v1")?;
        Ok(Self {
            master,
            audit: hmac::Key::new(hmac::HMAC_SHA256, &key),
        })
    }

    fn queue_key(&self, id: &str, secret: &[u8]) -> Result<aead::LessSafeKey> {
        if secret.len() != 32 {
            return Err(Error::Invalid(format!(
                "Queue item {id} is missing a valid per-message secret"
            )));
        }
        let key = derive(
            &self.master,
            secret,
            format!("mailbridge-queue:{id}").as_bytes(),
        )?;
        let key = aead::UnboundKey::new(&aead::AES_256_GCM, &key)
            .map_err(|_| Error::Invalid("invalid AES key".into()))?;
        Ok(aead::LessSafeKey::new(key))
    }

    pub(crate) fn encrypt(&self, id: &str, payload: &Value) -> Result<(String, Vec<u8>)> {
        let secret = random::<32>()?;
        let key = self.queue_key(id, &secret)?;
        let nonce = random::<12>()?;
        let mut bytes = Vec::from(nonce);
        bytes.resize(28, 0);
        serde_json::to_writer(&mut bytes, payload)?;
        let tag = key
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::empty(),
                &mut bytes[28..],
            )
            .map_err(|_| Error::Invalid("queue encryption failed".into()))?;
        bytes[12..28].copy_from_slice(tag.as_ref());
        Ok((STANDARD.encode(secret), bytes))
    }

    pub(crate) fn decrypt(&self, id: &str, secret: &str, mut bytes: Vec<u8>) -> Result<Value> {
        if bytes.len() < 29 {
            return Err(Error::Invalid(format!(
                "Queue item {id} is too short to decrypt"
            )));
        }
        let nonce = aead::Nonce::try_assume_unique_for_key(&bytes[..12])
            .map_err(|_| Error::Invalid("invalid queue nonce".into()))?;
        let tag = aead::Tag::try_from(&bytes[12..28])
            .map_err(|_| Error::Invalid("invalid queue tag".into()))?;
        let key = self.queue_key(id, &decode_base64(secret))?;
        let plaintext = key
            .open_in_place_separate_tag(nonce, aead::Aad::empty(), tag, &mut bytes[28..], 0..)
            .map_err(|_| Error::Invalid(format!("Queue item {id} failed authentication")))?;
        // Node's JSON.stringify can preserve unpaired UTF-16 surrogates in
        // queued text. Convert them to the same UTF-8 bytes as Buffer.from.
        let text = String::from_utf8_lossy(plaintext);
        Ok(crate::parse_js_json(&text)?.0)
    }

    pub(crate) fn sign(&self, bytes: &[u8]) -> String {
        let tag = hmac::sign(&self.audit, bytes);
        let mut result = String::with_capacity(tag.as_ref().len() * 2);
        for b in tag.as_ref() {
            write!(result, "{b:02x}").expect("writing to String");
        }
        result
    }
    pub(crate) fn hash(&self, namespace: &str, value: &str) -> Option<String> {
        let value = value.trim();
        (!value.is_empty()).then(|| self.sign(format!("{namespace}:{value}").as_bytes()))
    }
}

/// Produce the same compact serialization as JSON.stringify on parsed JSON.
/// Numeric keys precede the remaining insertion-ordered object properties.
pub fn js_stringify(value: &Value) -> String {
    fn write_value(out: &mut String, value: &Value) {
        match value {
            Value::Number(n) => {
                out.push_str(ryu_js::Buffer::new().format(n.as_f64().expect("finite JSON number")))
            }
            Value::Object(map) => {
                out.push('{');
                let mut entries: Vec<_> = map.iter().collect();
                entries.sort_by_key(|(key, _)| {
                    key.parse::<u32>()
                        .ok()
                        .filter(|n| n.to_string().as_str() == key.as_str())
                        .unwrap_or(u32::MAX)
                });
                for (i, (key, val)) in entries.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::to_string(key).expect("serializing a string"));
                    out.push(':');
                    write_value(out, val);
                }
                out.push('}');
            }
            Value::Array(items) => {
                out.push('[');
                for (i, val) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_value(out, val);
                }
                out.push(']');
            }
            _ => out.push_str(&value.to_string()),
        }
    }
    let mut out = String::new();
    write_value(&mut out, value);
    out
}
