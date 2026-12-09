use aws_lc_rs::aead;
use base64::{
    Engine, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use mailbridge_keys::PrivateKey;
use serde_json::Value;
use std::{fs, path::PathBuf, sync::OnceLock};
use zeroize::Zeroizing;

pub struct Mail {
    pub from: String,
    pub to: String,
    pub raw: Vec<u8>,
    pub binary: bool,
    pub source_ip: Option<String>,
}
impl Mail {
    pub fn parse(value: &Value, encrypted: bool) -> Option<Self> {
        let from = value.get("from")?.as_str()?;
        let to = value.get("to")?.as_str()?;
        if (!from.is_empty() && from.trim().is_empty()) || to.trim().is_empty() {
            return None;
        }
        let encoded = encrypted.then(|| value["rawBase64"].as_str()).flatten();
        let raw = match encoded {
            Some(s) => decode(s),
            None => value["raw"].as_str()?.as_bytes().to_vec(),
        };
        if raw.is_empty() {
            return None;
        }
        let source_ip = value["senderIp"]
            .as_str()
            .filter(|s| !s.is_empty())
            .or_else(|| (!encrypted).then(|| value["sourceIp"].as_str()).flatten())
            .map(str::to_owned);
        Some(Self {
            from: from.into(),
            to: to.into(),
            raw,
            binary: encoded.is_some(),
            source_ip,
        })
    }
}

// Node's Buffer.from(value, "base64") accepts both alphabets, whitespace,
// missing padding and non-canonical trailing bits.
fn decode(s: &str) -> Vec<u8> {
    // Buffer decodes the low byte of each UTF-16 unit for two-byte strings.
    let mut bytes: Vec<u8> = s
        .encode_utf16()
        .map(|c| c as u8)
        .take_while(|&b| b != b'=')
        .filter_map(|b| match b {
            b'-' => Some(b'+'),
            b'_' => Some(b'/'),
            b'+' | b'/' => Some(b),
            b if b.is_ascii_alphanumeric() => Some(b),
            _ => None,
        })
        .collect();
    if bytes.len() % 4 == 1 {
        bytes.pop();
    }
    let config = GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true);
    GeneralPurpose::new(&alphabet::STANDARD, config)
        .decode(bytes)
        .unwrap_or_default()
}
pub(crate) fn json_truthy(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(false) => false,
        Value::String(s) => !s.is_empty(),
        Value::Number(n) => n.as_f64() != Some(0.0),
        _ => true,
    }
}

pub fn envelope(value: &Value) -> bool {
    value.is_object()
        && ["version", "algorithm", "wrappedKey", "iv", "ciphertext"]
            .iter()
            .all(|k| json_truthy(&value[*k]))
}
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum DecryptError {
    Invalid,
    Unavailable,
}
pub struct Decryptor {
    path: Option<PathBuf>,
    key: OnceLock<PrivateKey>,
}
impl Decryptor {
    pub fn new(path: Option<PathBuf>) -> Self {
        Self {
            path,
            key: OnceLock::new(),
        }
    }
    fn key(&self) -> Option<&PrivateKey> {
        if let Some(key) = self.key.get() {
            return Some(key);
        }
        let pem_bytes = Zeroizing::new(fs::read(self.path.as_ref()?).ok()?);
        let key = PrivateKey::from_pem(&pem_bytes).ok()?;
        let _ = self.key.set(key);
        self.key.get()
    }
    pub fn open(&self, env: &Value) -> Result<Mail, DecryptError> {
        use DecryptError::{Invalid, Unavailable};
        if env["version"] != "v1" || env["algorithm"] != "RSA-OAEP-256+A256GCM" {
            return Err(Invalid);
        }
        let key = self.key().ok_or(Unavailable)?;
        let iv: [u8; 12] = decode(env["iv"].as_str().ok_or(Invalid)?)
            .try_into()
            .map_err(|_| Invalid)?;
        let mut ciphertext = Zeroizing::new(decode(env["ciphertext"].as_str().ok_or(Invalid)?));
        if ciphertext.len() <= 16 {
            return Err(Invalid);
        }
        let wrapped = decode(env["wrappedKey"].as_str().ok_or(Invalid)?);
        let aes_key = key.decrypt_oaep_sha256(&wrapped).map_err(|_| Unavailable)?;
        let aes = aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_256_GCM, &aes_key).map_err(|_| Unavailable)?,
        );
        let plaintext = aes
            .open_in_place(
                aead::Nonce::assume_unique_for_key(iv),
                aead::Aad::empty(),
                &mut ciphertext,
            )
            .map_err(|_| Unavailable)?;
        let text = String::from_utf8_lossy(plaintext);
        let (payload, _) = mailbridge_store::parse_js_json(&text).map_err(|_| Invalid)?;
        Mail::parse(&payload, true).ok_or(Invalid)
    }
}
