/// Split a target from optional command arguments, preserving quoted function names.
/// Quotes remain in the target so it can be passed directly to the script parser.
pub(crate) fn split_target_argument(input: &str) -> (&str, &str) {
    let input = input.trim();
    let mut quoted = false;
    let mut depth = 0usize;
    for (index, ch) in input.char_indices() {
        if ch == '"' {
            quoted = !quoted;
        } else if !quoted {
            match ch {
                '<' | '(' => depth += 1,
                '>' | ')' => depth = depth.saturating_sub(1),
                _ if ch.is_whitespace() && depth == 0 => {
                    let rest = input[index..].trim_start();
                    let next = rest.split_whitespace().next().unwrap_or_default();
                    if rest.starts_with('(')
                        || (input[..index].contains(')')
                            && matches!(
                                next,
                                "const"
                                    | "volatile"
                                    | "&"
                                    | "&&"
                                    | "const&"
                                    | "const&&"
                                    | "volatile&"
                                    | "volatile&&"
                            ))
                    {
                        continue;
                    }
                    return (&input[..index], rest);
                }
                _ => {}
            }
        }
    }
    (input, "")
}

#[cfg(test)]
mod tests {
    use super::split_target_argument;
    #[test]
    fn signatures_keep_type_spaces_and_method_qualifiers() {
        for name in [
            "lib.so:ns::A::read(const B &, V<X, Y>) const &",
            "ns::f(int, double)",
            "\"ns::f(int, double)\"",
        ] {
            assert_eq!(split_target_argument(&format!("{name} 3")), (name, "3"));
            assert_eq!(
                split_target_argument(&format!("{name} verbose")),
                (name, "verbose")
            );
        }
    }
}
