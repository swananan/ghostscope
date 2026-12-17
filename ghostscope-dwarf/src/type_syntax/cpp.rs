//! Small, bounded C++ name grammar shared by probes, casts and DWARF lookup.
//! Parse type spellings, never perform implicit conversions or instantiate templates.
#[derive(Debug, PartialEq, Eq)]
pub struct Signature {
    pub(crate) name: String,
    parameters: Vec<String>,
    qualifiers: String,
}

fn identifier(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn arguments(s: &str, depth: usize) -> Option<Vec<String>> {
    if depth > 32 {
        return None;
    }
    let mut args = vec![];
    let mut nesting = 0usize;
    let mut start = 0;
    for (i, ch) in s.char_indices() {
        match ch {
            '<' => nesting += 1,
            '>' => nesting = nesting.checked_sub(1)?,
            ',' if nesting == 0 => {
                args.push(canonical_type(&s[start..i], depth)?);
                start = i + 1;
            }
            _ => {}
        }
    }
    if nesting != 0 {
        return None;
    }
    args.push(canonical_type(&s[start..], depth)?);
    Some(args)
}

/// Parse cv tokens in either order, without matching prefixes of identifiers.
fn cv(text: &str, trailing: bool) -> Option<(&str, String)> {
    let mut rest = text.trim();
    let mut seen = [false; 2];
    let words = ["const", "volatile"];
    loop {
        let mut changed = false;
        for (i, word) in words.iter().enumerate() {
            let prefix = rest.strip_prefix(word).filter(|r| {
                r.is_empty() || r.starts_with(char::is_whitespace) || r.starts_with(['*', '&'])
            });
            let suffix = || {
                rest.strip_suffix(word)
                    .filter(|r| trailing && (r.ends_with(char::is_whitespace) || r.ends_with('>')))
            };
            if let Some(next) = prefix.or_else(suffix) {
                if seen[i] {
                    return None;
                }
                seen[i] = true;
                changed = true;
                rest = next.trim();
            }
        }
        if !changed {
            break;
        }
    }
    let mut qualifiers = String::new();
    for (word, present) in words.iter().zip(seen) {
        if present {
            qualifiers.push(' ');
            qualifiers.push_str(word);
        }
    }
    Some((rest, qualifiers))
}

fn canonical_type(s: &str, depth: usize) -> Option<String> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if depth > 0 && s.bytes().all(|b| b.is_ascii_digit()) {
        return Some(s.to_string());
    }
    let mut nesting = 0usize;
    let mut end = s.len();
    for (i, c) in s.char_indices() {
        match c {
            '<' => nesting += 1,
            '>' => nesting = nesting.checked_sub(1)?,
            '*' | '&' if nesting == 0 => {
                end = i;
                break;
            }
            _ => {}
        }
    }
    let (base, qualifiers) = cv(&s[..end], true)?;
    let mut result = if base.split_whitespace().all(|w| {
        matches!(
            w,
            "short" | "long" | "unsigned" | "signed" | "int" | "char" | "double"
        )
    }) && !base.is_empty()
    {
        base.split_whitespace().collect::<Vec<_>>().join(" ")
    } else {
        path(base, depth)?
    };
    result.push_str(&qualifiers);
    let mut tail = s[end..].trim();
    while let Some(rest) = tail.strip_prefix('*') {
        result.push('*');
        let (remaining, qualifiers) = cv(rest, false)?;
        result.push_str(&qualifiers);
        tail = remaining;
    }
    if !matches!(tail, "" | "&" | "&&") {
        return None;
    }
    result.push_str(tail);
    Some(result)
}

fn path(s: &str, depth: usize) -> Option<String> {
    let mut rest = s.trim().strip_prefix("::").unwrap_or(s.trim());
    let mut out = String::new();
    loop {
        let n = rest.find(['<', ':']).unwrap_or(rest.len());
        let word = rest[..n].trim();
        if !identifier(word) {
            return None;
        }
        out.push_str(word);
        rest = &rest[n..];
        if rest.starts_with('<') {
            let mut nesting = 0usize;
            let end = rest.char_indices().find_map(|(i, c)| {
                if c == '<' {
                    nesting += 1
                }
                if c == '>' {
                    nesting -= 1;
                    if nesting == 0 {
                        return Some(i);
                    }
                }
                None
            })?;
            let args = arguments(&rest[1..end], depth + 1)?;
            out.push('<');
            out.push_str(&args.join(","));
            out.push('>');
            rest = rest[end + 1..].trim_start();
        }
        if rest.is_empty() {
            return Some(out);
        }
        rest = rest.strip_prefix("::")?.trim_start();
        out.push_str("::");
    }
}

pub fn qualified_name(text: &str) -> Option<String> {
    path(text, 0)
}

impl Signature {
    pub fn parse(text: &str) -> Option<Self> {
        let (name, rest) = text.split_once('(')?;
        let (args, tail) = rest.split_once(')')?;
        let name = qualified_name(name)?;
        let parameters = if matches!(args.trim(), "" | "void") {
            vec![]
        } else {
            arguments(args, 0)?
        };
        let (tail, mut qualifiers) = cv(tail, false)?;
        if !matches!(tail, "" | "&" | "&&") {
            return None;
        }
        qualifiers.push_str(tail);
        Some(Self {
            name,
            parameters,
            qualifiers,
        })
    }

    pub(crate) fn leaf(&self) -> &str {
        crate::core::symbol_names::plain_leaf(&self.name)
            .split('<')
            .next()
            .unwrap_or_default()
    }

    pub(crate) fn matches(&self, other: &Self) -> bool {
        (self.name == other.name || self.name == crate::core::symbol_names::plain_leaf(&other.name))
            && self.parameters == other.parameters
            && self.qualifiers == other.qualifiers
    }

    pub(crate) fn demangled(text: &str) -> Option<Self> {
        Self::parse(text).or_else(|| {
            // Itanium function templates may include the return type.
            let mut depth = 0usize;
            for (i, ch) in text.char_indices() {
                match ch {
                    '<' => depth += 1,
                    '>' => depth = depth.checked_sub(1)?,
                    '(' => break,
                    ' ' if depth == 0 => {
                        if let Some(sig) = Self::parse(&text[i + 1..]) {
                            if sig.name.contains('<') {
                                return Some(sig);
                            }
                        }
                    }
                    _ => {}
                }
            }
            None
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn qualified_signatures_are_structural() {
        let parse = |s| Signature::parse(s).unwrap();
        let sig = parse("ns::Box<V<int>>::read(const ns::Item &,long long*) const &");
        assert_eq!(
            sig,
            parse("ns::Box<V<int> >::read(ns::Item const&, long long *) const&")
        );
        assert!(!sig.matches(&parse(
            "ns::Box<V<int>>::read(ns::Item const&,long long*) const &&"
        )));
        assert_eq!(
            parse("f(int* volatile const&) volatile const"),
            parse("f(int* const volatile&) const volatile")
        );
        assert!(!parse("ns::f(int)").matches(&parse("other::f(int)")));
        assert!(parse("f(int)").matches(&parse("ns::f(int)")));
        assert!(parse("f<int>(int)").matches(&Signature::demangled("int ns::f<int>(int)").unwrap()));
        for bad in [
            "f(int,)",
            "f(,)",
            "f(V<int)",
            "f(a b)",
            "f(int) bad",
            "f(int* constvolatile)",
            "f(const int const)",
            "f(int const**) const & &",
        ] {
            assert!(Signature::parse(bad).is_none(), "{bad}");
        }
    }
}
