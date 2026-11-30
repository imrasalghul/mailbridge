//! API v1 uses JavaScript strings. Keep an exceptional UTF-16 string in its
//! JSON spelling between middleware calls, converting it to UTF-8 at delivery.
use serde::{Serialize, Serializer};
use serde_bytes::{ByteBuf, Bytes};
use serde_json::{Value, value::RawValue};
use std::collections::HashMap;

#[derive(Default)]
pub(super) struct MiddlewareStrings {
    pub from: Option<Box<RawValue>>,
    pub to: Option<Box<RawValue>>,
    pub raw_email: Option<Box<RawValue>>,
}

pub(super) struct Reply {
    pub value: Value,
    pub strings: MiddlewareStrings,
}

impl Reply {
    pub fn parse(line: &str, operation: &str, strict: bool) -> serde_json::Result<Self> {
        let (value, wire) = if strict {
            mailbridge_js_json::parse_plugin_json(line)?
        } else {
            mailbridge_js_json::parse_js_json(line)?
        };
        let strings = match wire {
            Some(wire) if operation == "transform" && value["result"].is_object() => {
                // JavaScript also permits isolated surrogates in unknown property
                // names. Read keys as bytes so those properties can be ignored.
                type Fields<'a> = HashMap<ByteBuf, &'a RawValue>;
                let response: Fields<'_> = serde_json::from_str(&wire)?;
                let result = response[Bytes::new(b"result")];
                let fields: Fields<'_> = serde_json::from_str(result.get())?;
                let field = |key: &[u8]| fields.get(Bytes::new(key)).map(|raw| (*raw).to_owned());
                MiddlewareStrings {
                    from: field(b"from"),
                    to: field(b"to"),
                    raw_email: field(b"rawEmail"),
                }
            }
            _ => MiddlewareStrings::default(),
        };
        Ok(Self { value, strings })
    }
}

#[derive(Clone)]
pub(super) struct JsText {
    pub text: String,
    pub original_json: Option<Box<RawValue>>,
}

impl JsText {
    pub fn new(text: &str) -> Self {
        Self {
            text: text.into(),
            original_json: None,
        }
    }

    pub fn update(&mut self, result: &Value, original_json: Option<Box<RawValue>>) {
        if let Some(text) = result.as_str() {
            self.text = text.into();
            // Normal strings use the UTF-8 fast path even when some other
            // field in this response contained an isolated surrogate.
            self.original_json =
                original_json.filter(|raw| serde_json::from_str::<String>(raw.get()).is_err());
        }
    }
}

impl Serialize for JsText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.original_json {
            Some(raw) => raw.serialize(serializer),
            None => serializer.serialize_str(&self.text),
        }
    }
}
