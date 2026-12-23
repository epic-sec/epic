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

/// The largest source file that is read. The biggest hand-written Rust
/// files are a few hundred kilobytes, and generated ones a few megabytes.
pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// `std::fs::read_to_string` for a path taken from an untrusted tree: it
/// reads regular files only, and no more than [`MAX_FILE_BYTES`].
///
/// A repository can hold a symlink to anything. Reading one that points
/// at `/dev/zero` never ends and takes all the memory there is; opening a
/// FIFO waits forever for a writer; a sparse file claims gigabytes.
/// Anything that is not a regular file is refused before it is opened,
/// and the read itself is capped for the files (`/proc`) whose size on
/// disk says nothing.
pub fn read_file(path: impl AsRef<std::path::Path>) -> std::io::Result<String> {
    use std::io::{Error, ErrorKind, Read};
    let path = path.as_ref();
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() {
        return Err(Error::new(ErrorKind::InvalidInput, "not a regular file"));
    }
    let too_large = || {
        Error::new(
            ErrorKind::InvalidData,
            format!("larger than {} MiB", MAX_FILE_BYTES / (1024 * 1024)),
        )
    };
    if meta.len() > MAX_FILE_BYTES {
        return Err(too_large());
    }
    let mut text = String::new();
    std::fs::File::open(path)?
        .take(MAX_FILE_BYTES + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > MAX_FILE_BYTES {
        return Err(too_large());
    }
    Ok(text)
}

/// How long an expression, type or pattern may run before a file is
/// refused: the most tokens between two separators (`;`, `,`, `=>`, the
/// end of an item), added up along the deepest bracket nesting.
///
/// Brackets are not the only way to nest. `a = a = a = ..`, `!!!..x`,
/// `x.f().f().f()..`, `if a {} else if b {} else if ..`, `Vec<Vec<Vec<..`
/// and `|| || || ..` all build a tree one level deeper per repetition with
/// no bracket in sight, so [`MAX_NESTING`] never sees them, and at some
/// tens of thousands of repetitions the parser or a tree walk overflows
/// even the CLI's 256 MB stack. Hand-written code stays in the low
/// hundreds; the worst case measured (nested generics) needs under 13 KB
/// of stack per level, so this limit leaves a wide margin.
pub const MAX_CHAIN: usize = 4096;

/// Every word Rust reserves, in any edition, or gives a meaning in some
/// position -- except the six that are values or path roots (`self`,
/// `Self`, `crate`, `super`, `true`, `false`). Any of the rest may stand
/// before a closure (`move |a, b|`, `return |a, b|`, `&mut |a, b|`); a
/// value or an ordinary name may not.
const KEYWORDS: &[&str] = &[
    "abstract",
    "as",
    "async",
    "auto",
    "await",
    "become",
    "box",
    "break",
    "const",
    "continue",
    "default",
    "do",
    "dyn",
    "else",
    "enum",
    "extern",
    "final",
    "fn",
    "for",
    "gen",
    "if",
    "impl",
    "in",
    "let",
    "loop",
    "macro",
    "macro_rules",
    "match",
    "mod",
    "move",
    "mut",
    "override",
    "priv",
    "pub",
    "raw",
    "ref",
    "return",
    "safe",
    "static",
    "struct",
    "trait",
    "try",
    "type",
    "typeof",
    "union",
    "unsafe",
    "unsized",
    "use",
    "virtual",
    "where",
    "while",
    "yield",
];

/// An upper bound on how deep the syntax tree of `tokens` can nest
/// through anything but brackets, as described on [`MAX_CHAIN`].
///
/// A run ends at `;`, `=>` and where a `{ .. }` is followed by the start
/// of a new item or statement; none of them can sit inside a chain. A `,`
/// ends a run too, since list elements are siblings -- except in the two
/// delimiters that are not brackets and hold commas of their own:
///
/// - a closure's `|..|` (`|a, b| |a, b| ..`): a comma between the two
///   bars of a parameter list does not end the run;
/// - generics' `<..>` (`Map<u8, Map<u8, ..`): `<` has no reliable closer
///   at this level, so every `<` that could open generics is counted on
///   its own, across commas.
///
/// A `|` or `<` that follows an operand is an operator and opens nothing:
/// `A | B` and `1 << 3` in a table of ten thousand entries are flat.
/// (`x < y` cannot be told from `x<y>` here, so a `<` after a name is
/// counted.)
///
/// Attributes are not counted: they hang off a node as a flat list, and a
/// thousand lines of doc comment (each one a `#[doc = ".."]` to the
/// lexer) are not a thousand levels of anything.
///
/// Recurses once per bracket level: call it only on input that
/// [`max_nesting`] has already bounded.
pub fn max_chain(tokens: proc_macro2::TokenStream) -> usize {
    use proc_macro2::{Delimiter, Spacing, TokenTree as T};
    #[derive(PartialEq)]
    enum Prev {
        /// A literal or a bracket group: a finished operand.
        Value,
        /// A name that is not a keyword.
        Name,
        Other,
    }
    // Tokens since the last separator, and generics-opening `<` since the
    // last separator that is not a comma.
    let (mut run, mut angles) = (0usize, 0usize);
    let (mut longest, mut deepest_group) = (0usize, 0usize);
    let (mut after_brace, mut after_eq) = (false, false);
    let mut prev = Prev::Other;
    // Between the two bars of a closure's parameter list.
    let mut in_params = false;
    // Inside `#[..]` / `#![..]`: past the `#`, before the bracket group.
    let mut in_attribute = false;
    for tt in tokens {
        if in_attribute {
            match &tt {
                T::Punct(p) if p.as_char() == '!' => continue,
                T::Group(g) if g.delimiter() == Delimiter::Bracket => {
                    deepest_group = deepest_group.max(max_chain(g.stream()));
                    in_attribute = false;
                    continue;
                }
                _ => in_attribute = false,
            }
        }
        let mut end_run = false;
        if after_brace {
            // `{ .. } else`, `{ .. }.f()`, `{ .. } + 1` carry on; a name,
            // a literal, an attribute or a label starts something new.
            end_run = match &tt {
                T::Ident(i) => i != "else" && i != "as",
                T::Literal(_) => true,
                T::Punct(p) => matches!(p.as_char(), '#' | '\''),
                T::Group(_) => false,
            };
            after_brace = false;
        }
        if end_run {
            (run, angles, in_params) = (0, 0, false);
        }
        if matches!(&tt, T::Punct(p) if p.as_char() == '#') {
            in_attribute = true;
            continue;
        }
        run += 1;
        // An operator made of `<` or `|`, as opposed to an opening one.
        let mut operator = false;
        match &tt {
            T::Group(g) => {
                deepest_group = deepest_group.max(max_chain(g.stream()));
                after_brace = g.delimiter() == Delimiter::Brace;
            }
            T::Punct(p) => match p.as_char() {
                ';' => (run, angles, in_params) = (0, 0, false),
                '>' if after_eq => (run, angles, in_params) = (0, 0, false),
                ',' if !in_params => run = 0,
                '<' if prev == Prev::Value => operator = true,
                '<' => angles += 1,
                '|' if in_params => in_params = false,
                '|' if prev == Prev::Other => in_params = true,
                '|' => operator = true,
                _ => {}
            },
            _ => {}
        }
        after_eq =
            matches!(&tt, T::Punct(p) if p.as_char() == '=' && p.spacing() == Spacing::Joint);
        prev = match &tt {
            T::Literal(_) | T::Group(_) => Prev::Value,
            T::Ident(i) if !KEYWORDS.contains(&i.to_string().as_str()) => Prev::Name,
            // The first half of `<<` or `||`: the second half belongs to
            // the same operator.
            T::Punct(p) if operator && p.spacing() == Spacing::Joint => prev,
            _ => Prev::Other,
        };
        longest = longest.max(run).max(angles);
    }
    longest + deepest_group
}

/// [`max_chain`] of everything `syn::parse_file` could go on to parse
/// from `source`: the whole text, or the text after a `#!` first line
/// when the whole does not lex. 0 when nothing lexes -- then there is
/// nothing to parse either.
fn chain_in(source: &str) -> usize {
    let lexed = |text: &str| text.parse::<proc_macro2::TokenStream>().map(max_chain);
    lexed(source).unwrap_or_else(|_| {
        let text = source.strip_prefix('\u{feff}').unwrap_or(source);
        let rest = match text.find('\n') {
            Some(newline) if text.starts_with("#!") => &text[newline..],
            _ => return 0,
        };
        lexed(rest).unwrap_or(0)
    })
}

/// `syn::parse_file`, refusing input that nests deeper than
/// [`MAX_NESTING`] brackets or chains longer than [`MAX_CHAIN`] with an
/// ordinary parse error, so callers report the file as skipped like any
/// other file they could not parse.
pub fn parse_file(source: &str) -> syn::Result<syn::File> {
    let refuse = |why: String| {
        Err(syn::Error::new(
            proc_macro2::Span::call_site(),
            format!("{why}; the file was not analyzed"),
        ))
    };
    let depth = max_nesting(source);
    if depth > MAX_NESTING {
        return refuse(format!(
            "brackets nest {depth} levels deep (limit {MAX_NESTING})"
        ));
    }
    let chain = chain_in(source);
    if chain > MAX_CHAIN {
        return refuse(format!(
            "an expression or type runs {chain} tokens without a `;` or `,` (limit {MAX_CHAIN})"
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

    fn refused_for_chain(src: &str) -> bool {
        match parse_file(src) {
            Ok(_) => false,
            Err(e) => {
                let e = e.to_string();
                assert!(e.contains("tokens without a `;` or `,`"), "{e}");
                true
            }
        }
    }

    /// Every way found to nest without a bracket, 20,000 levels deep.
    /// Each of these killed the process with a stack overflow, in syn's
    /// parser or in a tree walk after it. They run here on the test
    /// thread's ordinary 2 MB stack: being refused takes no recursion.
    #[test]
    fn bracketless_nesting_is_an_error_not_a_crash() {
        let n = 20_000;
        let rep = |unit: &str| unit.repeat(n);
        let bodies = [
            format!("let mut a = 0; {}1;", rep("a = ")),
            format!("loop {{ {}; }}", rep("break ")),
            format!("return {};", rep("return ")),
            format!("let v = {}x;", rep("|| ")),
            format!("let v = {}x;", rep("|a, b| ")),
            format!("let v = {}x;", rep("move |a: u8, b: u8| ")),
            format!("let v = {}x;", rep("&mut |a, b| ")),
            format!("return {}x;", rep("return |a, b| ")),
            format!("let v = {}x;", rep("|a, (b, c)| ")),
            format!("let v = {}x;", rep("!")),
            format!("let v = {}x;", rep("&")),
            format!("let v = {}x;", rep("*")),
            format!("let v = {}x;", rep("- ")),
            format!("let v = x{};", rep("()")),
            format!("let v = x{};", rep(".f()")),
            format!("let v = x{};", rep(".f")),
            format!("let v = x{};", rep("[0]")),
            format!("let v = x{};", rep("?")),
            format!("let v = x{};", rep(" as u8")),
            format!("let v = x{};", rep(" + 1")),
            format!("let v = x{};", rep(".await")),
            format!("let v = {}x;", rep("#[a] !")),
            format!("if a {{}} {}", rep("else if a {} ")),
            format!("let v: {}u8{} = x;", rep("Vec<"), rep(">")),
            format!("let v: {}u8{} = x;", rep("Map<u8, "), rep(">")),
            format!("let v: {}u8 = x;", rep("&")),
            format!("let v: {}u8 = x;", rep("*const ")),
            format!("let v: {}u8 = x;", rep("fn() -> ")),
            format!("let v: {}u8 = x;", rep("fn(u8, u8) -> ")),
            format!("let {}v = x;", rep("&")),
            format!("let v = a{};", rep("::a")),
        ];
        for body in bodies {
            let src = format!("fn f() {{ {body} }}");
            assert!(refused_for_chain(&src), "accepted: {}", &src[..60]);
        }
    }

    /// A chain spread over many bracket levels is as deep as one on a
    /// single level: the lengths add up along the nesting.
    #[test]
    fn chains_add_up_across_brackets() {
        let level = format!("{}(", "!".repeat(100));
        let src = format!(
            "fn f() {{ let v = {}x{}; }}",
            level.repeat(60),
            ")".repeat(60)
        );
        assert!(max_nesting(&src) < MAX_NESTING);
        assert!(refused_for_chain(&src));
    }

    /// Long is not deep. None of these nests, however many elements, and
    /// all of them appear in real (often generated) code.
    #[test]
    fn long_flat_code_is_not_refused() {
        let n = 6_000;
        let rep = |unit: &str| unit.repeat(n);
        let sources = [
            format!("const T: [u8; {n}] = [{}];", rep("0x1f, ")),
            format!("const T: &[u64] = &[{}];", rep("1 << 3, ")),
            format!("const T: &[u8] = &[{}];", rep("A | B, ")),
            format!("fn f() {{ {} }}", rep("let x = g(1, 2)?;\n")),
            format!("fn f() {{ {} }}", rep("if a { b(); }\n")),
            format!("fn f() {{ {} }}", rep("if a { b() } else { c() }\n")),
            format!("fn f() {{ {} }}", rep("for i in 0..n { b(); }\n")),
            format!(
                "fn f() {{ match x {{ {} _ => {{}} }} }}",
                rep("(A, 1) => { g(); }\n")
            ),
            format!(
                "fn f() {{ match x {{ {} _ => 0 }}; }}",
                rep("-1 | 2 => 5,\n")
            ),
            format!(
                "fn f() {{ match x {{ {} _ => 0 }}; }}",
                rep("a if a < 3 => 5,\n")
            ),
            rep("/// A line of documentation.\n") + "fn f() {}",
            rep("//! A line of module documentation.\n"),
            rep("#[inline] #[cfg(test)]\n") + "fn f() {}",
            rep("fn f() {}\n"),
            rep("pub struct S { a: u8, b: Vec<u8> }\nimpl S { fn f(&self) {} }\n"),
            format!("enum E {{ {} }}", rep("V(u8),\n")),
            format!("fn f() {{ g({}); }}", rep("|a, b| a + b, ")),
            format!("fn f() {{ g({}); }}", rep("a || b, x | y, 1 | 2, ")),
            format!("fn f() {{ g({}); }}", rep("1 <= y, 1 << 2, (x) < y, ")),
            format!(
                "fn f() {{ let s = S {{ {} }}; }}",
                rep("a: 1 < y, b: (x) < y, ")
            ),
            format!(
                "macro_rules! m {{ {} }}",
                rep("(a $x:expr) => { $x + 1 };\n")
            ),
        ];
        for src in sources {
            if let Err(e) = parse_file(&src) {
                panic!("refused: {e}\n{}", &src[..80]);
            }
        }
    }

    /// The limit is far above anything written by hand, and what it lets
    /// through is safe on the stack the CLI gives the analysis.
    #[test]
    fn a_chain_under_the_limit_still_parses() {
        let chains = [
            format!("let v = {}x;", "!".repeat(MAX_CHAIN - 10)),
            format!("let v = x{};", ".f()".repeat(MAX_CHAIN / 4 - 10)),
            format!(
                "let v: {}u8{} = x;",
                "Vec<".repeat(MAX_CHAIN / 3 - 10),
                ">".repeat(MAX_CHAIN / 3 - 10)
            ),
        ];
        for body in chains {
            let src = format!("fn f() {{ {body} }}");
            let parsed = std::thread::Builder::new()
                .stack_size(256 * 1024 * 1024)
                .spawn(move || parse_file(&src).is_ok())
                .unwrap()
                .join()
                .unwrap();
            assert!(parsed);
        }
    }

    /// syn drops a `#!` first line that is not an attribute and parses the
    /// rest, even when that line does not lex. The rest is still checked.
    #[test]
    fn a_shebang_line_does_not_hide_a_chain() {
        let src = format!(
            "#!/usr/bin/env \"run\nfn f() {{ let v = {}x; }}",
            "!".repeat(50_000)
        );
        assert!(src.parse::<proc_macro2::TokenStream>().is_err());
        assert!(refused_for_chain(&src));
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("epic-source-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn read_file_reads_an_ordinary_file() {
        let dir = scratch("ordinary");
        std::fs::write(dir.join("a.rs"), "fn f() {}").unwrap();
        assert_eq!(read_file(dir.join("a.rs")).unwrap(), "fn f() {}");
        assert!(read_file(dir.join("missing.rs")).is_err());
        // A directory named like a source file is not one.
        std::fs::create_dir(dir.join("d.rs")).unwrap();
        assert!(read_file(dir.join("d.rs")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_file_refuses_a_file_over_the_limit() {
        let dir = scratch("huge");
        let path = dir.join("huge.rs");
        // Sparse: claims the size without writing it.
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(MAX_FILE_BYTES + 1).unwrap();
        let err = read_file(&path).unwrap_err().to_string();
        assert!(err.contains("larger than 64 MiB"), "{err}");
        file.set_len(1024).unwrap();
        assert_eq!(read_file(&path).unwrap().len(), 1024);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A checked-out repository can hold a symlink to a device. Reading
    /// `/dev/zero` as a source file never ended and took all the memory
    /// there was; opening a FIFO waited forever for a writer.
    #[cfg(unix)]
    #[test]
    fn read_file_refuses_devices_and_pipes() {
        let dir = scratch("special");
        let link = dir.join("zero.rs");
        std::os::unix::fs::symlink("/dev/zero", &link).unwrap();
        let err = read_file(&link).unwrap_err().to_string();
        assert!(err.contains("not a regular file"), "{err}");

        // A symlink to a real file is read like the file.
        std::fs::write(dir.join("real.rs"), "fn f() {}").unwrap();
        std::os::unix::fs::symlink(dir.join("real.rs"), dir.join("link.rs")).unwrap();
        assert_eq!(read_file(dir.join("link.rs")).unwrap(), "fn f() {}");

        let fifo = dir.join("pipe.rs");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        if made.is_ok_and(|s| s.success()) {
            let err = read_file(&fifo).unwrap_err().to_string();
            assert!(err.contains("not a regular file"), "{err}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
