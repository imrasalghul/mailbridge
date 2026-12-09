use mail_parser::{
    HeaderName, Message, MessagePart, decoders::charsets::map::charset_decoder,
    parsers::MessageStream,
};
use std::{borrow::Cow, collections::BTreeMap};

pub(super) fn attachment_name<'a>(
    msg: &Message<'_>,
    part: &'a MessagePart<'_>,
) -> Option<Cow<'a, str>> {
    for (header_name, key) in [
        (HeaderName::ContentDisposition, "filename"),
        (HeaderName::ContentType, "name"),
    ] {
        let Some(header) = part.headers().iter().find(|h| h.name == header_name) else {
            continue;
        };
        let parsed = header
            .value
            .as_content_type()
            .and_then(|v| v.attribute(key));
        let raw = msg
            .raw_message
            .get(header.offset_start as usize..header.offset_end as usize);
        let name = raw
            .filter(|v| v.contains(&b'*'))
            .and_then(|v| extended_parameter(&String::from_utf8_lossy(v), key))
            .map(Cow::Owned)
            .or_else(|| parsed.map(Cow::Borrowed));
        if let Some(name) = name.filter(|s| !s.is_empty()) {
            return Some(name);
        }
    }
    None
}

// mail-parser converts each RFC 2231 segment to Unicode separately. The wire
// format permits a charset character (or a percent escape) to span segments.
fn extended_parameter(raw: &str, key: &str) -> Option<String> {
    let mut segments = BTreeMap::new();
    let mut charset = None;
    let mut quoted = false;
    let mut escaped = false;
    let parameters = raw
        .split(|c| {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                quoted = !quoted;
            } else if !quoted && c == ';' {
                return true;
            }
            false
        })
        .skip(1);
    for parameter in parameters {
        let Some((name, value)) = parameter.split_once('=') else {
            continue;
        };
        let Some((base, suffix)) = name.trim().split_once('*') else {
            continue;
        };
        if !base.eq_ignore_ascii_case(key) {
            continue;
        }
        let number = suffix.strip_suffix('*').unwrap_or(suffix);
        let position = if suffix.is_empty() {
            0
        } else if number.bytes().all(|b| b.is_ascii_digit())
            && let Ok(n) = number.parse::<usize>()
        {
            n
        } else {
            continue;
        };
        let mut value = unquote(value.trim());
        if position == 0
            && (suffix.is_empty() || suffix.ends_with('*'))
            && let Some((label, rest)) = value.split_once('\'')
            && let Some((_, data)) = rest.split_once('\'')
        {
            charset = Some(label.to_owned());
            value = data.to_owned();
        }
        segments.insert(position, value);
    }
    if segments.is_empty() {
        return None;
    }
    let mut joined: String = segments.into_values().collect();
    if let Some(label) = charset {
        let bytes = percent_decode(&joined);
        let mut decoded = charset_decoder(label.as_bytes()).map_or_else(
            || String::from_utf8_lossy(&bytes).into_owned(),
            |decode| decode(&bytes),
        );
        // Node strips a leading UTF-16 byte-order mark, but retains a UTF-8 BOM.
        if matches!(bytes.as_slice(), [0xff, 0xfe, ..] | [0xfe, 0xff, ..])
            && decoded.starts_with('\u{feff}')
        {
            decoded.drain(..'\u{feff}'.len_utf8());
        }
        Some(decoded)
    } else if joined.contains("=?") {
        joined.push('\n');
        MessageStream::new(joined.as_bytes())
            .parse_unstructured()
            .as_text()
            .map(str::to_owned)
    } else {
        Some(joined)
    }
}

fn unquote(value: &str) -> String {
    let value = value
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(value);
    let mut chars = value.chars().peekable();
    let mut output = String::with_capacity(value.len());
    while let Some(c) = chars.next() {
        match c {
            '\\' => output.extend(chars.next()),
            '\r' | '\n' => {
                if c == '\r' && chars.peek() == Some(&'\n') {
                    chars.next();
                }
                while matches!(chars.peek(), Some(' ' | '\t')) {
                    chars.next();
                }
                output.push(' ');
            }
            _ => output.push(c),
        }
    }
    output
}

fn percent_decode(value: &str) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(value.len());
    let mut bytes = value.as_bytes();
    while let Some((&byte, rest)) = bytes.split_first() {
        if byte == b'%'
            && let [hi, lo, remaining @ ..] = rest
            && let (Some(hi), Some(lo)) =
                (char::from(*hi).to_digit(16), char::from(*lo).to_digit(16))
        {
            decoded.push((hi * 16 + lo) as u8);
            bytes = remaining;
        } else {
            // libmime translates percent escapes to quoted-printable before
            // decoding. An incomplete or non-hex escape leaves a literal '='.
            decoded.push(if byte == b'%' { b'=' } else { byte });
            bytes = rest;
        }
    }
    decoded
}
