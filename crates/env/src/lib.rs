//! Mailbridge's Node-compatible dotenv file format.
use regex::Regex;
use std::{collections::BTreeMap, sync::LazyLock};

/// Open an optional regular file and read from the checked descriptor. A missing
/// file returns None. Modern profiles reject links before reading their target.
pub fn read_optional(
    path: &std::path::Path,
    follow_symlinks: bool,
) -> std::io::Result<Option<String>> {
    use std::{
        fs,
        io::{self, Read},
    };
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | if follow_symlinks { 0 } else { libc::O_NOFOLLOW });
    }
    #[cfg(not(unix))]
    if !follow_symlinks && fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(io::Error::other("refusing symbolic link"));
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
}

/// Parse dotenv assignments, preserving literal dollar signs, quoted multiline
/// values and backslashes. Later assignments overwrite earlier ones in the file.
/// The caller chooses how to merge those values with its process environment.
pub fn parse_env(input: &str) -> BTreeMap<String, String> {
    // Mirrors dotenv's assignment grammar. JavaScript's whitespace additionally
    // includes the byte-order mark. Quoted values can span several lines.
    static ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?m)^[\s\uFEFF]*(?:export\s+)?([a-zA-Z0-9_.-]+)(?:\s*=\s*?|:\s+?)(\s*'(?:\\'|[^'])*'|\s*"(?:\\"|[^"])*"|\s*`(?:\\`|[^`])*`|[^#\r\n]+)?\s*(?:#.*)?$"#).expect("valid dotenv assignment regex")
    });
    let text = input.replace("\r\n", "\n").replace('\r', "\n");
    let mut settings = BTreeMap::new();
    for fields in ASSIGNMENT.captures_iter(&text) {
        let raw = fields
            .get(2)
            .map_or("", |m| m.as_str())
            .trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
        let value = match raw.as_bytes().first().copied() {
            Some(quote @ (b'\'' | b'"' | b'`'))
                if raw.len() >= 2 && raw.ends_with(char::from(quote)) =>
            {
                let inner = &raw[1..raw.len() - 1];
                if quote == b'"' {
                    inner.replace("\\n", "\n").replace("\\r", "\r")
                } else {
                    inner.to_owned()
                }
            }
            _ => raw.to_owned(),
        };
        settings.insert(fields[1].to_owned(), value);
    }
    settings
}

#[cfg(test)]
mod tests {
    use super::parse_env;

    #[test]
    fn reads_the_setup_format_and_node_quoting_rules() {
        let file = concat!(
            "\u{feff}export ALPHA = one # ignored\r\n",
            "SPACE: '   value $ALPHA   '\n",
            "MULTI=\"line one\r\nline two\\nthree\\rfour\" # comment\n",
            "LITERAL=double $$ and ${NAME}\n",
            "BACKTICK=`#a\r\nb`\n",
            "EMPTY=\n",
            "QUOTED='don\\'t'\n",
            "BAD LINE\n",
            "a.key-with-dashes = 1\nALPHA=last\n"
        );
        let env = parse_env(file);
        assert_eq!(env.len(), 8);
        assert_eq!(env["ALPHA"], "last");
        assert_eq!(env["SPACE"], "   value $ALPHA   ");
        assert_eq!(env["MULTI"], "line one\nline two\nthree\rfour");
        assert_eq!(env["LITERAL"], "double $$ and ${NAME}");
        assert_eq!(env["BACKTICK"], "#a\nb");
        assert_eq!(env["EMPTY"], "");
        assert_eq!(env["QUOTED"], "don\\'t");
        assert_eq!(env["a.key-with-dashes"], "1");
    }
}
