//! Parsing a source file without trusting it.

/// How deeply brackets may nest before a file is refused. Hand-written
/// Rust stays under a few dozen levels; the parser and every tree walk
/// after it recurse once per level, so a (usually generated) file nested
/// thousands deep overflowed the stack and killed the whole process --
/// which no error handling can catch.
pub const MAX_NESTING: usize = 256;

/// The deepest `(`/`[`/`{` nesting in `source`. A plain character scan:
/// brackets inside strings and comments are counted too, which can only
/// over-estimate, and only for text with hundreds of unclosed brackets.
pub fn max_nesting(source: &str) -> usize {
    let (mut depth, mut deepest) = (0usize, 0usize);
    for byte in source.bytes() {
        match byte {
            b'(' | b'[' | b'{' => {
                depth += 1;
                deepest = deepest.max(depth);
            }
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    deepest
}

/// `syn::parse_file`, refusing input nested deeper than [`MAX_NESTING`]
/// with an ordinary parse error, so callers report the file as skipped
/// like any other file they could not parse.
pub fn parse_file(source: &str) -> syn::Result<syn::File> {
    let depth = max_nesting(source);
    if depth > MAX_NESTING {
        return Err(syn::Error::new(
            proc_macro2::Span::call_site(),
            format!(
                "brackets nest {depth} levels deep (limit {MAX_NESTING}); the file was not analyzed"
            ),
        ));
    }
    syn::parse_file(source)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_source_parses() {
        assert!(parse_file("fn f() { let x = (1 + [2][0]); }").is_ok());
    }

    #[test]
    fn deep_nesting_is_an_error_not_a_crash() {
        let n = 100_000;
        let src = format!("fn f() {{ let x = {}1{}; }}", "(".repeat(n), ")".repeat(n));
        let err = parse_file(&src).unwrap_err().to_string();
        assert!(err.contains("levels deep"), "{err}");
    }

    #[test]
    fn nesting_at_the_limit_still_parses() {
        // `fn f() { .. }` is one level, the parentheses the rest.
        let n = MAX_NESTING - 1;
        let src = format!("fn f() {{ let x = {}1{}; }}", "(".repeat(n), ")".repeat(n));
        assert_eq!(max_nesting(&src), MAX_NESTING);
        // Run where the stack is known to be large enough for the parser.
        let parsed = std::thread::Builder::new()
            .stack_size(64 * 1024 * 1024)
            .spawn(move || parse_file(&src).is_ok())
            .unwrap()
            .join()
            .unwrap();
        assert!(parsed);
    }
}
