//! Derived MIME alternatives for the message shapes that mailparser converts.
use ego_tree::iter::Edge;
use linkify::{LinkFinder, LinkKind};
use scraper::{Html, Node};
use std::fmt::Write;

// he uses the shortest named HTML entity, preferring lower-case aliases at tied
// length. Generate the reverse lookup from the same WHATWG names used by the parser.
type Entities = std::collections::HashMap<(u32, u32), &'static str>;
static ENTITIES: std::sync::LazyLock<Entities> = std::sync::LazyLock::new(|| {
    let mut names = Entities::new();
    fn rank(name: &str) -> (usize, bool, &str) {
        (
            name.len(),
            name.bytes().any(|b| b.is_ascii_uppercase()),
            name,
        )
    }
    for (name, &key) in web_atoms::NAMED_ENTITIES.entries() {
        if !name.ends_with(';') {
            continue;
        }
        let previous = names.entry(key).or_insert(*name);
        if rank(name) < rank(previous) {
            *previous = name;
        }
    }
    names
});

fn escape(text: &str, out: &mut String) {
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let pair = chars.peek().and_then(|next| {
            if next.is_ascii() && c.is_ascii() {
                None
            } else {
                ENTITIES.get(&(c as u32, *next as u32))
            }
        });
        if let Some(name) = pair {
            out.push('&');
            out.push_str(name);
            chars.next();
            continue;
        }
        let named = matches!(c, '&' | '<' | '>' | '"' | '\'' | '`') || c as u32 >= 0xa0;
        if let Some(name) = named.then(|| ENTITIES.get(&(c as u32, 0))).flatten() {
            out.push('&');
            out.push_str(name);
        } else if matches!(c as u32, 1..=9 | 11 | 12 | 14..=31 | 127 | 129 | 141 | 143 | 144 | 157 | 160..)
        {
            let _ = write!(out, "&#x{:X};", c as u32);
        } else {
            out.push(c);
        }
    }
}

pub(super) fn from_text(text: &str) -> String {
    let mut encoded = String::new();
    let mut end = 0;
    let mut finder = LinkFinder::new();
    finder.url_must_have_scheme(false);
    for link in finder.links(text) {
        escape(&text[end..link.start()], &mut encoded);
        let value = link.as_str();
        let prefix = if *link.kind() == LinkKind::Email {
            "mailto:"
        } else if !value.contains("://") {
            "http://"
        } else {
            ""
        };
        let _ = write!(
            encoded,
            "<a href=\"{prefix}{}\">",
            value.replace('"', "&quot;")
        );
        escape(value, &mut encoded);
        encoded.push_str("</a>");
        end = link.end();
    }
    escape(&text[end..], &mut encoded);
    let mut result = String::from("<p>");
    let mut pending = 0;
    for line in encoded.trim().split('\n') {
        if !line.is_empty() {
            if pending == 1 {
                result.push_str("<br/>");
            } else if pending > 1 {
                result.push_str("</p><p>");
            }
            result.push_str(line.trim_end_matches([' ', '\t']));
            pending = 0;
        }
        pending += 1;
    }
    result.push_str("</p>");
    result
}

#[derive(Default)]
struct Text {
    output: String,
    leading: usize,
    margin: usize,
    breaks: usize,
    space: bool,
    width: usize,
}

impl Text {
    fn child(&mut self, parents: &mut Vec<Text>, leading: usize, reserve: usize) {
        let child = Text {
            leading,
            margin: self.margin + reserve,
            ..Text::default()
        };
        parents.push(std::mem::replace(self, child));
    }

    fn finish(&mut self, parents: &mut Vec<Text>, trailing: usize) {
        let child = std::mem::replace(self, parents.pop().expect("paired HTML traversal"));
        let breaks = self.breaks.max(child.leading);
        if self.output.is_empty() {
            self.leading = breaks;
        }
        self.breaks = breaks;
        self.literal(&child.output);
        self.breaks = child.breaks.max(trailing);
    }
    fn flush(&mut self) {
        if self.breaks > 0 && !self.output.is_empty() {
            self.output.extend(std::iter::repeat_n('\n', self.breaks));
            self.width = 0;
        }
        self.breaks = 0;
    }
    fn literal(&mut self, s: &str) {
        self.flush();
        self.output.push_str(s);
        self.width = s
            .rsplit_once('\n')
            .map_or(self.width + s.chars().count(), |(_, tail)| {
                tail.chars().count()
            });
        self.space = false;
    }
    fn append(&mut self, s: &str) {
        let space = |c: char| matches!(c, ' ' | '\t' | '\r' | '\n' | '\x0c' | '\u{200b}');
        if s.is_empty() {
            return;
        }
        self.space |= s.starts_with(space);
        for word in s.split(space).filter(|word| !word.is_empty()) {
            if self.breaks > 0 {
                self.space = false;
            }
            self.flush();
            let n = word.chars().count();
            if self.space && self.width > 0 && !self.output.ends_with([' ', '\n']) {
                if self.margin + self.width + 1 + n > 80 {
                    self.output.push('\n');
                    self.width = 0;
                } else {
                    self.output.push(' ');
                    self.width += 1;
                }
            }
            self.output.push_str(word);
            self.width += n;
            self.space = true;
        }
        self.space = s.ends_with(space);
    }
}

// Bound nesting before constructing the DOM. Comments, void elements and
// implicitly closed siblings do not increase the nesting depth in mailparser.
fn too_deep(mut html: &str) -> bool {
    use std::collections::HashMap;
    let mut open = Vec::new();
    let mut counts = HashMap::new();
    while let Some((_, tail)) = html.split_once('<') {
        if let Some(comment) = tail.strip_prefix("!--") {
            let Some((_, after)) = comment.split_once("-->") else {
                break;
            };
            html = after;
            continue;
        }
        let (name, closing) = tail.strip_prefix('/').map_or((tail, false), |t| (t, true));
        let length = name
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b':' | b'_'))
            .count();
        if length == 0 {
            html = tail;
            continue;
        }
        let Some((_, after)) = name[length..].split_once('>') else {
            break;
        };
        html = after;
        let name = name[..length].to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "area"
                | "base"
                | "br"
                | "col"
                | "embed"
                | "hr"
                | "img"
                | "input"
                | "link"
                | "meta"
                | "param"
                | "source"
                | "track"
                | "wbr"
                | "p"
                | "li"
                | "dt"
                | "dd"
                | "option"
                | "optgroup"
                | "tr"
                | "td"
                | "th"
                | "thead"
                | "tbody"
                | "tfoot"
                | "rt"
                | "rp"
        ) {
            continue;
        }
        if !closing {
            *counts.entry(name.clone()).or_insert(0usize) += 1;
            open.push(name);
            if open.len() > 1000 {
                return true;
            }
        } else if counts.get(&name).copied().unwrap_or_default() != 0 {
            while let Some(tag) = open.pop() {
                if let Some(count) = counts.get_mut(&tag) {
                    *count -= 1;
                }
                if tag == name {
                    break;
                }
            }
        }
    }
    false
}

pub(super) fn to_text(html: &str) -> String {
    // mailparser truncates html-to-text input to 16 Mi characters, and omits the text
    // alternative when conversion exceeds the nesting limit. The original HTML survives.
    const LIMIT: usize = 1 << 24;
    let mut limit = LIMIT.min(html.len());
    while !html.is_char_boundary(limit) {
        limit -= 1;
    }
    let html = &html[..limit];
    if too_deep(html) {
        return String::new();
    }
    let tree = Html::parse_document(html);
    let mut out = Text::default();
    let (mut skip, mut heading, mut pre, mut depth) = (0usize, 0usize, 0usize, 0usize);
    let mut lists: Vec<Option<usize>> = Vec::new();
    let mut parents = Vec::new();
    let mut prefixes: Vec<String> = Vec::new();
    let mut anchors = Vec::new();
    for edge in tree.tree.root().traverse() {
        let (node, open) = match edge {
            Edge::Open(n) => (n, true),
            Edge::Close(n) => (n, false),
        };
        match node.value() {
            Node::Text(s) if open && skip == 0 => {
                if pre > 0 {
                    out.literal(s);
                } else if heading > 0 {
                    out.append(&s.to_uppercase());
                } else {
                    out.append(s);
                }
            }
            Node::Element(el) => {
                if open {
                    depth += 1;
                } else {
                    depth -= 1;
                }
                if depth > 1000 {
                    return String::new();
                }
                let name = el.name();
                if matches!(name, "script" | "style" | "head" | "template") {
                    if open {
                        skip += 1;
                    } else {
                        skip -= 1;
                    }
                    continue;
                }
                if skip > 0 {
                    continue;
                }
                let block = match name {
                    "p" | "blockquote" | "pre" | "hr" => Some((2, 2)),
                    "div" | "article" | "aside" | "footer" | "form" | "header" | "main" | "nav"
                    | "section" => Some((1, 1)),
                    "h1" | "h2" | "h3" => Some((3, 2)),
                    "h4" | "h5" | "h6" => Some((2, 2)),
                    "ul" | "ol" => {
                        if node
                            .parent()
                            .and_then(|n| n.value().as_element())
                            .is_some_and(|p| p.name() == "li")
                        {
                            Some((1, 1))
                        } else {
                            Some((2, 2))
                        }
                    }
                    "li" if !lists.is_empty() => Some((1, 1)),
                    _ => None,
                };
                if open && let Some((leading, _)) = block {
                    let reserve = match name {
                        "blockquote" => 2,
                        "li" => {
                            let mut prefix = if let Some(Some(n)) = lists.last_mut() {
                                let prefix = format!(" {n}. ");
                                *n = n.saturating_add(1);
                                prefix
                            } else {
                                " * ".into()
                            };
                            if lists.len() > 1 {
                                prefix = prefix.trim_start().to_owned();
                            }
                            let len = prefix.len();
                            prefixes.push(prefix);
                            len
                        }
                        _ => 0,
                    };
                    out.child(&mut parents, leading, reserve);
                }
                match name {
                    "blockquote" if !open => {
                        out.output = out
                            .output
                            .trim_matches('\n')
                            .split('\n')
                            .map(|line| format!("> {line}"))
                            .collect::<Vec<_>>()
                            .join("\n")
                    }
                    "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                        if open {
                            heading += 1;
                        } else {
                            heading -= 1;
                        }
                    }
                    "br" if open => {
                        out.literal("\n");
                    }
                    "img" if open => {
                        let alt = el.attr("alt").unwrap_or_default();
                        match el.attr("src").filter(|v| !v.is_empty()) {
                            Some(src) if alt.is_empty() => out.append(&format!("[{src}]")),
                            Some(src) => out.append(&format!("{alt} [{src}]")),
                            None => out.append(alt),
                        }
                    }
                    "a" if open => anchors.push(out.output.len()),
                    "a" => {
                        let start = anchors.pop();
                        if let Some(href) = el
                            .attr("href")
                            .filter(|s| !s.is_empty() && !s.starts_with('#'))
                        {
                            let href = href.strip_prefix("mailto:").unwrap_or(href);
                            if start == Some(out.output.len()) {
                                out.append(href);
                            } else {
                                out.append(&format!(" [{href}]"));
                            }
                        }
                    }
                    "pre" => {
                        if open {
                            pre += 1;
                        } else {
                            pre -= 1;
                        }
                    }
                    "ul" | "ol" if open => lists.push(
                        (name == "ol")
                            .then(|| el.attr("start").and_then(|s| s.parse().ok()).unwrap_or(1)),
                    ),
                    "ul" | "ol" => {
                        lists.pop();
                    }
                    "li" if !open && !lists.is_empty() => {
                        let prefix = prefixes.pop().unwrap_or_default();
                        let indent = format!("\n{}", " ".repeat(prefix.len()));
                        out.output = prefix + &out.output.replace('\n', &indent);
                    }
                    "hr" if open => {
                        out.literal(&"-".repeat(80));
                    }
                    _ => {}
                }
                if !open && let Some((_, trailing)) = block {
                    out.finish(&mut parents, trailing);
                }
            }
            _ => {}
        }
    }
    out.output
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generates_plain_text_for_root_html() {
        assert_eq!(
            to_text("<p>Hello <b>there</b></p><img src='cid:logo'>"),
            "Hello there\n\n[cid:logo]"
        );
        assert_eq!(
            to_text("<p>Contact <a href='https://example.invalid'>support</a>.</p>"),
            "Contact support [https://example.invalid]."
        );
    }
}
