//! Compatibility with JavaScript JSON values which have no exact serde_json::Value representation.
use indexmap::IndexMap;
use serde::de::Error as _;
use serde_bytes::ByteBuf;
use serde_json::{Error, Result};
use serde_json::{Value, value::RawValue};
use std::fmt::Write;

/// Parse a webhook as JavaScript JSON. For an isolated UTF-16 surrogate or a
/// non-finite Number, return the original JSON.stringify form as well. The
/// UTF-8 application view replaces lone surrogates just as Node Buffer.from does.
pub fn parse_js_json(input: &str) -> Result<(Value, Option<String>)> {
    parse(input, true)
}

/// Decode an API v1 response. JSON.stringify represents overflowing numbers
/// as null; this also lets strict validation reject them in numeric fields.
pub fn parse_plugin_json(input: &str) -> Result<(Value, Option<String>)> {
    parse(input, false)
}

fn parse(input: &str, preserve_numeric_truthiness: bool) -> Result<(Value, Option<String>)> {
    match serde_json::from_str(input) {
        Ok(value) => Ok((value, None)),
        Err(error) => {
            if !input.contains("\\u") && !error.to_string().starts_with("number out of range") {
                return Err(error);
            }
            // RawValue validates the JSON grammar while preserving lexical numbers and strings.
            let raw = serde_json::from_str::<&RawValue>(input)?;
            let (value, wire) = parse_exceptional(raw, 0, preserve_numeric_truthiness)?;
            Ok((value, Some(wire)))
        }
    }
}

fn parse_exceptional(
    raw: &RawValue,
    depth: usize,
    preserve_numeric_truthiness: bool,
) -> Result<(Value, String)> {
    if depth >= 128 {
        return Err(Error::custom("JSON nesting limit exceeded"));
    }
    let token = raw.get();
    if let Ok(value) = serde_json::from_str::<Value>(token) {
        let wire = js_stringify(&value);
        return Ok((value, wire));
    }
    match token.as_bytes().first() {
        Some(b'"') => {
            let bytes: ByteBuf = serde_json::from_str(token)?;
            let (lossy, wire) = quoted(&bytes)?;
            Ok((Value::String(lossy), wire))
        }
        Some(b'{') => {
            let mut entries: IndexMap<ByteBuf, &RawValue> = serde_json::from_str(token)?;
            // Ordinary (non-index) keys keep insertion order. Duplicate keys
            // retain their original position and take the last assigned value.
            entries.sort_by_cached_key(|bytes, _| {
                std::str::from_utf8(bytes)
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok().filter(|n| n.to_string() == s))
                    .unwrap_or(u32::MAX)
            });
            let mut map = serde_json::Map::new();
            let mut wire = String::from("{");
            for (i, (bytes, raw)) in entries.into_iter().enumerate() {
                let (key, literal) = quoted(&bytes)?;
                let (value, serialized) =
                    parse_exceptional(raw, depth + 1, preserve_numeric_truthiness)?;
                map.insert(key, value);
                if i > 0 {
                    wire.push(',');
                }
                wire.push_str(&literal);
                wire.push(':');
                wire.push_str(&serialized);
            }
            wire.push('}');
            Ok((Value::Object(map), wire))
        }
        Some(b'[') => {
            let entries: Vec<&RawValue> = serde_json::from_str(token)?;
            let mut items = Vec::with_capacity(entries.len());
            let mut wire = String::from("[");
            for raw in entries {
                let (value, serialized) =
                    parse_exceptional(raw, depth + 1, preserve_numeric_truthiness)?;
                if !items.is_empty() {
                    wire.push(',');
                }
                items.push(value);
                wire.push_str(&serialized);
            }
            wire.push(']');
            Ok((Value::Array(items), wire))
        }
        _ => {
            let number = token
                .parse::<f64>()
                .map_err(|_| Error::custom("invalid JSON number"))?;
            if !number.is_infinite() {
                return Err(Error::custom("invalid JSON value"));
            }
            let app_value = if preserve_numeric_truthiness {
                Value::from(f64::MAX.copysign(number))
            } else {
                Value::Null
            };
            Ok((app_value, String::from("null")))
        }
    }
}

fn quoted(mut bytes: &[u8]) -> Result<(String, String)> {
    let mut lossy = String::new();
    let mut wire = String::from("\"");
    while !bytes.is_empty() {
        let (prefix, remaining) = match std::str::from_utf8(bytes) {
            Ok(valid) => (valid, &[][..]),
            Err(err) => (
                std::str::from_utf8(&bytes[..err.valid_up_to()]).expect("validated UTF-8 prefix"),
                &bytes[err.valid_up_to()..],
            ),
        };
        let encoded = serde_json::to_string(prefix)?;
        wire.push_str(&encoded[1..encoded.len() - 1]);
        lossy.push_str(prefix);
        if remaining.is_empty() {
            break;
        }
        // serde_json's byte-string deserializer uses WTF-8 for unpaired UTF-16
        // surrogates. Normal scalar values have already been consumed above.
        let [0xed, high @ 0xa0..=0xbf, low @ 0x80..=0xbf, rest @ ..] = remaining else {
            return Err(Error::custom("invalid JSON string"));
        };
        let surrogate = 0xd000 | (u16::from(*high & 0x3f) << 6) | u16::from(*low & 0x3f);
        write!(wire, "\\u{surrogate:04x}").expect("writing to a String");
        lossy.push(char::REPLACEMENT_CHARACTER);
        bytes = rest;
    }
    wire.push('"');
    Ok((lossy, wire))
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

#[cfg(test)]
mod tests {
    use super::parse_js_json;
    #[test]
    fn preserves_js_numbers_and_well_formed_stringify_of_unpaired_surrogates() {
        let input = r#"{"z":[1e400,-1e400,"a\ud800b","\ud83d\ude00"],"2":-0.0,"01":2,"1":1.0,"\udfff":"x","z":[1e400,-1e400,"a\ud800b","\ud83d\ude00"]}"#;
        let (v, wire) = parse_js_json(input).unwrap();
        assert_eq!(v["z"][2], "a�b");
        assert_eq!(
            wire.unwrap(),
            r#"{"1":1,"2":0,"z":[null,null,"a\ud800b","😀"],"01":2,"\udfff":"x"}"#
        );
        assert!(parse_js_json(r#"{"x":01e400}"#).is_err());
    }
}
