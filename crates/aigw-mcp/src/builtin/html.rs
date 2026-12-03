// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! HTML → lesbarer Text für `web_fetch` (AIGW-133).
//!
//! Bewusst einfache eigene Umwandlung statt eines vollständigen HTML-Parsers: ein Durchlauf
//! über den Text, Tags werden erkannt und verworfen, Inhalte von `script`, `style`,
//! `noscript`, `template`, `svg`, `iframe` … entfallen ganz, Block-Elemente werden zu
//! Zeilenumbrüchen, Überschriften und Listen erhalten eine Markdown-artige Markierung, Links
//! werden als `Text (URL)` ausgegeben. Zeichenreferenzen (`&amp;`, `&#228;`, `&#xE4;`) werden
//! aufgelöst. Ziel ist Text für ein Sprachmodell, kein originalgetreues Rendering; fehlerhaftes
//! HTML führt nie zu einem Fehler, schlimmstenfalls zu etwas mehr Rauschen.

use url::Url;

/// Elemente, deren Inhalt komplett entfällt.
const SKIP_CONTENT: &[&str] = &[
    "script", "style", "noscript", "template", "svg", "math", "iframe", "object", "canvas",
    "select", "button",
];

/// Elemente, die eine neue Zeile beginnen bzw. beenden.
const BLOCK: &[&str] = &[
    "address",
    "article",
    "aside",
    "blockquote",
    "body",
    "caption",
    "dd",
    "details",
    "div",
    "dl",
    "dt",
    "fieldset",
    "figcaption",
    "figure",
    "footer",
    "form",
    "header",
    "hr",
    "html",
    "li",
    "main",
    "nav",
    "ol",
    "p",
    "pre",
    "section",
    "summary",
    "table",
    "tbody",
    "thead",
    "tfoot",
    "title",
    "tr",
    "ul",
];

/// Wandelt HTML in Text um. `base` löst relative Links auf (sonst bleiben sie relativ).
pub fn html_to_text(html: &str, base: Option<&Url>) -> String {
    let mut out = Out::default();
    let b = html.as_bytes();
    let mut i = 0;
    // Offener Link: (Ziel, Länge der Ausgabe bei Beginn).
    let mut link: Option<(String, usize)> = None;
    let mut pre_depth = 0usize;
    while i < b.len() {
        if b[i] != b'<' {
            let end = memchr(b'<', &b[i..]).map_or(b.len(), |p| i + p);
            out.text(&decode_entities(&html[i..end]), pre_depth > 0);
            i = end;
            continue;
        }
        // Kommentar, Doctype, Verarbeitungsanweisung, CDATA.
        if b[i..].starts_with(b"<!--") {
            i = find(b, i + 4, b"-->").map_or(b.len(), |p| p + 3);
            continue;
        }
        if b[i..].starts_with(b"<!") || b[i..].starts_with(b"<?") {
            i = memchr(b'>', &b[i..]).map_or(b.len(), |p| i + p + 1);
            continue;
        }
        let Some(tag) = parse_tag(html, i) else {
            // Kein Tag (z. B. `a < b`): als Text behandeln.
            out.text("<", pre_depth > 0);
            i += 1;
            continue;
        };
        i = tag.end;
        let name = tag.name.as_str();
        if !tag.closing && SKIP_CONTENT.contains(&name) {
            if !tag.self_closing {
                i = skip_element(b, i, name);
            }
            continue;
        }
        match (name, tag.closing) {
            ("br", _) => out.newline(1),
            ("pre", false) => {
                out.newline(2);
                pre_depth += 1;
            }
            ("pre", true) => {
                pre_depth = pre_depth.saturating_sub(1);
                out.newline(2);
            }
            ("li", false) => {
                out.newline(1);
                out.raw("- ");
            }
            ("td" | "th", false) => out.raw(" "),
            (h, false) if is_heading(h) => {
                out.newline(2);
                let level = usize::from(h.as_bytes()[1] - b'0');
                out.raw(&"#".repeat(level));
                out.raw(" ");
            }
            (h, true) if is_heading(h) => out.newline(2),
            ("a", false) => {
                link = tag
                    .href
                    .as_deref()
                    .and_then(|h| resolve_link(h, base))
                    .map(|h| (h, out.buf.len()));
            }
            ("a", true) => {
                if let Some((href, start)) = link.take() {
                    let text = out.buf.get(start..).unwrap_or_default().trim().to_owned();
                    if !text.is_empty() && text != href {
                        out.raw(&format!(" ({href})"));
                    } else if text.is_empty() {
                        out.raw(&href);
                    }
                }
            }
            ("p" | "div" | "section" | "article" | "blockquote" | "table" | "ul" | "ol", _) => {
                out.newline(2);
            }
            (n, _) if BLOCK.contains(&n) => out.newline(1),
            _ => {}
        }
    }
    out.finish()
}

fn is_heading(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() == 2 && b[0] == b'h' && (b'1'..=b'6').contains(&b[1])
}

/// Link-Ziel für die Ausgabe: nur http(s) (aufgelöst gegen `base`), keine `javascript:`-,
/// `data:`-, `mailto:`-Links oder reine Sprungmarken.
fn resolve_link(href: &str, base: Option<&Url>) -> Option<String> {
    let href = decode_entities(href.trim());
    if href.is_empty() || href.starts_with('#') {
        return None;
    }
    let url = match base {
        Some(b) => b.join(&href).ok()?,
        None => Url::parse(&href).ok()?,
    };
    matches!(url.scheme(), "http" | "https").then(|| url.to_string())
}

/// Ausgabe mit Zusammenfassung von Leerraum und Zeilenumbrüchen.
#[derive(Default)]
struct Out {
    buf: String,
    /// Offene Leerzeichen (werden erst vor dem nächsten Zeichen geschrieben).
    space: bool,
}

impl Out {
    fn text(&mut self, t: &str, pre: bool) {
        if pre {
            self.space = false;
            self.buf.push_str(t);
            return;
        }
        for c in t.chars() {
            if c.is_whitespace() {
                self.space = true;
            } else {
                if self.space && !self.buf.is_empty() && !self.buf.ends_with(['\n', ' ']) {
                    self.buf.push(' ');
                }
                self.space = false;
                self.buf.push(c);
            }
        }
    }

    fn raw(&mut self, s: &str) {
        if self.space && !self.buf.is_empty() && !self.buf.ends_with(['\n', ' ']) {
            self.buf.push(' ');
        }
        self.space = false;
        self.buf.push_str(s);
    }

    /// Sorgt für mindestens `n` Zeilenumbrüche am Ende (außer am Anfang).
    fn newline(&mut self, n: usize) {
        self.space = false;
        while self.buf.ends_with(' ') {
            self.buf.pop();
        }
        if self.buf.is_empty() {
            return;
        }
        let have = self.buf.len() - self.buf.trim_end_matches('\n').len();
        for _ in have..n {
            self.buf.push('\n');
        }
    }

    fn finish(self) -> String {
        // Zeilen rechts kürzen, höchstens eine Leerzeile in Folge.
        let mut out = String::with_capacity(self.buf.len());
        let mut blank = 0;
        for line in self.buf.lines() {
            let line = line.trim_end();
            if line.trim().is_empty() {
                blank += 1;
                if blank > 1 {
                    continue;
                }
                out.push('\n');
            } else {
                blank = 0;
                out.push_str(line);
                out.push('\n');
            }
        }
        out.trim().to_owned()
    }
}

/// Ein erkanntes Tag.
struct Tag {
    name: String,
    closing: bool,
    self_closing: bool,
    href: Option<String>,
    /// Index hinter `>`.
    end: usize,
}

/// Liest ein Tag ab `start` (`<`); `None`, wenn dort kein Tag beginnt.
fn parse_tag(s: &str, start: usize) -> Option<Tag> {
    let b = s.as_bytes();
    let mut i = start + 1;
    let closing = b.get(i) == Some(&b'/');
    if closing {
        i += 1;
    }
    let name_start = i;
    while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'-' || b[i] == b':') {
        i += 1;
    }
    if i == name_start || !b[name_start].is_ascii_alphabetic() {
        return None;
    }
    let name = s[name_start..i].to_ascii_lowercase();
    let mut href = None;
    let mut self_closing = false;
    // Attribute bis `>` (außerhalb von Anführungszeichen).
    loop {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        match b.get(i) {
            None => {
                return Some(Tag {
                    name,
                    closing,
                    self_closing,
                    href,
                    end: b.len(),
                });
            }
            Some(b'>') => {
                return Some(Tag {
                    name,
                    closing,
                    self_closing,
                    href,
                    end: i + 1,
                });
            }
            Some(b'/') => {
                self_closing = true;
                i += 1;
                continue;
            }
            _ => {}
        }
        self_closing = false;
        let an_start = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && !b"=>/".contains(&b[i]) {
            i += 1;
        }
        let attr = s[an_start..i].to_ascii_lowercase();
        if i == an_start {
            // Unerwartetes Zeichen überspringen.
            i += 1;
            continue;
        }
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if b.get(i) != Some(&b'=') {
            continue;
        }
        i += 1;
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let value = match b.get(i) {
            Some(q @ (b'"' | b'\'')) => {
                let q = *q;
                let v_start = i + 1;
                let v_end = memchr(q, &b[v_start..]).map_or(b.len(), |p| v_start + p);
                i = (v_end + 1).min(b.len());
                &s[v_start..v_end]
            }
            _ => {
                let v_start = i;
                while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'>' {
                    i += 1;
                }
                &s[v_start..i]
            }
        };
        if attr == "href" && href.is_none() {
            href = Some(value.to_owned());
        }
    }
}

/// Überspringt den Inhalt bis zum schließenden Tag `</name` (ohne Groß-/Kleinschreibung).
fn skip_element(b: &[u8], from: usize, name: &str) -> usize {
    let needle: Vec<u8> = format!("</{name}").into_bytes();
    let mut i = from;
    while let Some(p) = memchr(b'<', &b[i..]) {
        let at = i + p;
        if b.len() >= at + needle.len() && b[at..at + needle.len()].eq_ignore_ascii_case(&needle) {
            let after = b.get(at + needle.len());
            if after.is_none_or(|c| c.is_ascii_whitespace() || *c == b'>' || *c == b'/') {
                return memchr(b'>', &b[at..]).map_or(b.len(), |q| at + q + 1);
            }
        }
        i = at + 1;
    }
    b.len()
}

fn memchr(c: u8, s: &[u8]) -> Option<usize> {
    s.iter().position(|x| *x == c)
}

fn find(b: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    b.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| from + p)
}

/// Löst Zeichenreferenzen auf (benannte aus einer kleinen Tabelle, numerische vollständig).
pub fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(p) = rest.find('&') {
        out.push_str(&rest[..p]);
        rest = &rest[p..];
        let end = rest[1..]
            .char_indices()
            .take(32)
            .find(|(_, c)| *c == ';' || c.is_whitespace() || *c == '&')
            .filter(|(_, c)| *c == ';')
            .map(|(i, _)| i + 1);
        let decoded = end.and_then(|e| entity(&rest[1..e]).map(|c| (c, e + 1)));
        match decoded {
            Some((c, len)) => {
                out.push(c);
                rest = &rest[len..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn entity(name: &str) -> Option<char> {
    if let Some(num) = name.strip_prefix('#') {
        let code = match num.strip_prefix(['x', 'X']) {
            Some(hex) => u32::from_str_radix(hex, 16).ok()?,
            None => num.parse().ok()?,
        };
        return Some(
            char::from_u32(code)
                .filter(|c| *c != '\0')
                .unwrap_or('\u{FFFD}'),
        );
    }
    Some(match name {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        "nbsp" => ' ',
        "ndash" => '–',
        "mdash" => '—',
        "hellip" => '…',
        "copy" => '©',
        "reg" => '®',
        "trade" => '™',
        "laquo" => '«',
        "raquo" => '»',
        "bdquo" => '„',
        "ldquo" => '“',
        "rdquo" => '”',
        "lsquo" => '‘',
        "rsquo" => '’',
        "sbquo" => '‚',
        "bull" => '•',
        "middot" => '·',
        "euro" => '€',
        "deg" => '°',
        "times" => '×',
        "auml" => 'ä',
        "ouml" => 'ö',
        "uuml" => 'ü',
        "Auml" => 'Ä',
        "Ouml" => 'Ö',
        "Uuml" => 'Ü',
        "szlig" => 'ß',
        "eacute" => 'é',
        "egrave" => 'è',
        "aacute" => 'á',
        "agrave" => 'à',
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_scripts_styles_and_comments() {
        let html = r#"<!DOCTYPE html><html><head><title>Titel</title>
            <style>body { color: red }</style>
            <script>alert("<p>böse</p>")</script></head>
            <body><!-- versteckt --><p>Hallo <b>Welt</b>!</p>
            <noscript>ohne JS</noscript><SCRIPT type="x">var a = "</scr" + "ipt>";</SCRIPT>
            <p>Ende</p></body></html>"#;
        let t = html_to_text(html, None);
        assert_eq!(t, "Titel\n\nHallo Welt!\n\nEnde");
        assert!(!t.contains("alert") && !t.contains("color") && !t.contains("versteckt"));
    }

    #[test]
    fn structure_headings_lists_links() {
        let base = Url::parse("https://example.org/docs/a.html").unwrap();
        let html = "<h1>Kopf</h1><ul><li>eins</li><li>zwei <a href=\"b.html\">mehr</a></li></ul>\
                    <p>Zeile<br>zwei</p><a href=\"javascript:x()\">js</a> \
                    <a href='https://x.example/'>https://x.example/</a>";
        let t = html_to_text(html, Some(&base));
        assert_eq!(
            t,
            "# Kopf\n\n- eins\n- zwei mehr (https://example.org/docs/b.html)\n\nZeile\nzwei\n\njs https://x.example/"
        );
    }

    #[test]
    fn whitespace_pre_and_entities() {
        let html = "<p>  a\n\n   b&nbsp;&amp;&#228;&#xFC;&unknown; &lt;tag&gt; </p><pre>x  =  1\n  y</pre>";
        let t = html_to_text(html, None);
        assert_eq!(t, "a b &äü&unknown; <tag>\n\nx  =  1\n  y");
    }

    #[test]
    fn broken_html_never_panics() {
        for html in [
            "<",
            "<a href=",
            "<a href=\"x",
            "<script>never closed",
            "a < b && c > d",
            "<p",
            "&#xFFFFFFFF; &#0; &",
            "<div><<<>>></div>",
            "ü<ä>ö",
        ] {
            let _ = html_to_text(html, None);
        }
        assert_eq!(html_to_text("a < b", None), "a < b");
        assert_eq!(decode_entities("&#xFFFFFFFF;"), "\u{FFFD}");
    }
}
