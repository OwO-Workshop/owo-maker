//! Deterministic KiCad 10 S-expression lexer, AST parser, and canonical pretty-printer.

use serde::{Deserialize, Serialize};

use crate::error::{CadCoreError, CadCoreResult};

/// Source location span (1-based line and column, 0-based byte offset).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Span {
    /// 1-based line number.
    pub line: usize,
    /// 1-based UTF-8 column number.
    pub column: usize,
    /// 0-based byte offset in the source text.
    pub offset: usize,
}

/// Atomic KiCad S-expression token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SexprAtom {
    /// Unquoted identifier, keyword, or numeric token.
    Symbol(String),
    /// Double-quoted string literal (stored unescaped).
    QuotedString(String),
}

impl SexprAtom {
    /// Returns the underlying text of this atom regardless of quoting.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Symbol(text) | Self::QuotedString(text) => text.as_str(),
        }
    }
}

/// KiCad S-expression abstract syntax tree node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Sexpr {
    /// Atomic value (symbol, number, or quoted string).
    Atom {
        /// Atom value.
        value: SexprAtom,
        /// Source span of the atom.
        span: Span,
    },
    /// Parenthesized list of child S-expressions.
    List {
        /// Ordered elements inside `(...)`.
        items: Vec<Sexpr>,
        /// Source span of the opening `(`.
        span: Span,
    },
}

impl Sexpr {
    /// Constructs a symbol atom with a default span.
    #[must_use]
    pub fn symbol(value: impl Into<String>) -> Self {
        Self::Atom {
            value: SexprAtom::Symbol(value.into()),
            span: Span::default(),
        }
    }

    /// Constructs a double-quoted string atom with a default span.
    #[must_use]
    pub fn string(value: impl Into<String>) -> Self {
        Self::Atom {
            value: SexprAtom::QuotedString(value.into()),
            span: Span::default(),
        }
    }

    /// Constructs a numeric symbol atom formatted cleanly for KiCad.
    #[must_use]
    pub fn number(value: f64) -> Self {
        Self::symbol(format_kicad_number(value))
    }

    /// Constructs an integer symbol atom.
    #[must_use]
    pub fn int(value: i64) -> Self {
        Self::symbol(value.to_string())
    }

    /// Constructs a list node with a default span.
    #[must_use]
    pub fn list(items: Vec<Self>) -> Self {
        Self::List {
            items,
            span: Span::default(),
        }
    }

    /// Returns the source span of this node.
    #[must_use]
    pub const fn span(&self) -> Span {
        match self {
            Self::Atom { span, .. } | Self::List { span, .. } => *span,
        }
    }

    /// Returns the head symbol name if this node is a non-empty list beginning with a symbol.
    #[must_use]
    pub fn head(&self) -> Option<&str> {
        match self {
            Self::List { items, .. } => match items.first() {
                Some(Self::Atom {
                    value: SexprAtom::Symbol(name),
                    ..
                }) => Some(name.as_str()),
                _ => None,
            },
            Self::Atom { .. } => None,
        }
    }

    /// Returns the string text if this node is an atom.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Atom { value, .. } => Some(value.as_str()),
            Self::List { .. } => None,
        }
    }

    /// Returns `true` if this node is an unquoted symbol atom.
    #[must_use]
    pub const fn is_symbol(&self) -> bool {
        matches!(
            self,
            Self::Atom {
                value: SexprAtom::Symbol(_),
                ..
            }
        )
    }

    /// Parses this atom as a finite `f64` if possible.
    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        self.as_str()?.parse::<f64>().ok().filter(|v| v.is_finite())
    }

    /// Parses this atom as an `i64` if possible.
    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        self.as_str()?.parse::<i64>().ok()
    }

    /// Returns the slice of list items, or an empty slice for atoms.
    #[must_use]
    pub fn items(&self) -> &[Self] {
        match self {
            Self::List { items, .. } => items.as_slice(),
            Self::Atom { .. } => &[],
        }
    }

    /// Finds the first direct child list whose head equals `tag`.
    #[must_use]
    pub fn find_child(&self, tag: &str) -> Option<&Self> {
        self.items().iter().find(|child| child.head() == Some(tag))
    }

    /// Iterates over all direct child lists whose head equals `tag`.
    pub fn find_children<'a>(&'a self, tag: &'a str) -> impl Iterator<Item = &'a Self> {
        self.items()
            .iter()
            .filter(move |child| child.head() == Some(tag))
    }

    /// Returns the first atom argument of the direct child list `(tag <value>)`.
    #[must_use]
    pub fn child_str(&self, tag: &str) -> Option<&str> {
        self.find_child(tag)?.items().get(1)?.as_str()
    }

    /// Returns the first finite `f64` argument of the direct child list `(tag <number>)`.
    #[must_use]
    pub fn child_f64(&self, tag: &str) -> Option<f64> {
        self.find_child(tag)?.items().get(1)?.as_f64()
    }

    /// Compares two S-expressions for structural equality while ignoring source spans.
    #[must_use]
    pub fn eq_ignoring_spans(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Atom { value: a, .. }, Self::Atom { value: b, .. }) => a == b,
            (Self::List { items: a, .. }, Self::List { items: b, .. }) => {
                a.len() == b.len()
                    && a.iter()
                        .zip(b.iter())
                        .all(|(left, right)| left.eq_ignoring_spans(right))
            }
            _ => false,
        }
    }
}

/// Formats a floating-point coordinate cleanly for KiCad S-expressions without trailing zeros.
#[must_use]
pub fn format_kicad_number(value: f64) -> String {
    if !value.is_finite() {
        return "0".to_owned();
    }
    if value.abs() < 1e-9 {
        return "0".to_owned();
    }
    let rounded = if value.abs() < 1e12 {
        (value * 1_000_000.0).round() / 1_000_000.0
    } else {
        value.round()
    };
    if rounded.abs() < 1e-9 {
        return "0".to_owned();
    }
    let mut rendered = format!("{rounded:.6}");
    while rendered.ends_with('0') {
        rendered.pop();
    }
    if rendered.ends_with('.') {
        rendered.pop();
    }
    rendered
}

/// Internal lexer token kind.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    LParen,
    RParen,
    Symbol(String),
    QuotedString(String),
}

/// Lexed token paired with its 1-based source span.
#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    span: Span,
}

/// Stateful UTF-8 cursor tracking line, column, and byte offset.
struct Lexer<'a> {
    input: &'a str,
    offset: usize,
    line: usize,
    column: usize,
}

impl<'a> Lexer<'a> {
    /// Initializes a lexer cursor at line 1, column 1, byte offset 0.
    const fn new(input: &'a str) -> Self {
        Self {
            input,
            offset: 0,
            line: 1,
            column: 1,
        }
    }

    /// Returns the cursor's current 1-based source span.
    const fn span(&self) -> Span {
        Span {
            line: self.line,
            column: self.column,
            offset: self.offset,
        }
    }

    /// Peeks the next UTF-8 character without advancing.
    fn peek(&self) -> Option<char> {
        self.input[self.offset..].chars().next()
    }

    /// Advances the cursor by one UTF-8 character, updating line and column counters.
    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.offset += ch.len_utf8();
        if ch == '\n' {
            self.line += 1;
            self.column = 1;
        } else {
            self.column += 1;
        }
        Some(ch)
    }

    /// Skips ASCII/Unicode whitespace and `# ...` line comments.
    fn skip_whitespace_and_comments(&mut self) {
        while let Some(ch) = self.peek() {
            if ch.is_whitespace() {
                let _ = self.bump();
            } else if ch == '#' {
                while let Some(comment_ch) = self.bump() {
                    if comment_ch == '\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    /// Lexes a double-quoted string literal with backslash escape decoding.
    fn lex_quoted_string(&mut self) -> CadCoreResult<Token> {
        let start_span = self.span();
        let _ = self.bump();
        let mut out = String::new();
        while let Some(ch) = self.bump() {
            match ch {
                '"' => {
                    return Ok(Token {
                        kind: TokenKind::QuotedString(out),
                        span: start_span,
                    });
                }
                '\\' => {
                    let Some(escaped) = self.bump() else {
                        return Err(CadCoreError::SexprParse {
                            line: start_span.line,
                            column: start_span.column,
                            message: "unterminated escape sequence in string literal".to_owned(),
                        });
                    };
                    match escaped {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        other => out.push(other),
                    }
                }
                other => out.push(other),
            }
        }
        Err(CadCoreError::SexprParse {
            line: start_span.line,
            column: start_span.column,
            message: "unterminated quoted string literal".to_owned(),
        })
    }

    /// Lexes an unquoted symbol or numeric token until delimiter or whitespace.
    fn lex_symbol(&mut self) -> Token {
        let start_span = self.span();
        let start_offset = self.offset;
        while let Some(ch) = self.peek() {
            if ch.is_whitespace() || matches!(ch, '(' | ')' | '"' | '#') {
                break;
            }
            let _ = self.bump();
        }
        let text = self.input[start_offset..self.offset].to_owned();
        Token {
            kind: TokenKind::Symbol(text),
            span: start_span,
        }
    }

    /// Tokenizes the entire input buffer into balanced token entries.
    fn tokenize(&mut self) -> CadCoreResult<Vec<Token>> {
        let mut tokens = Vec::new();
        loop {
            self.skip_whitespace_and_comments();
            let Some(ch) = self.peek() else {
                break;
            };
            let token = match ch {
                '(' => {
                    let span = self.span();
                    let _ = self.bump();
                    Token {
                        kind: TokenKind::LParen,
                        span,
                    }
                }
                ')' => {
                    let span = self.span();
                    let _ = self.bump();
                    Token {
                        kind: TokenKind::RParen,
                        span,
                    }
                }
                '"' => self.lex_quoted_string()?,
                _ => self.lex_symbol(),
            };
            tokens.push(token);
        }
        Ok(tokens)
    }
}

/// Parses lexed S-expression tokens using an explicit heap stack to avoid recursion overflow.
fn parse_tokens(tokens: &[Token]) -> CadCoreResult<Vec<Sexpr>> {
    let mut stack: Vec<(Span, Vec<Sexpr>)> = Vec::new();
    let mut top_level: Vec<Sexpr> = Vec::new();

    for token in tokens {
        let node = match &token.kind {
            TokenKind::LParen => {
                stack.push((token.span, Vec::new()));
                continue;
            }
            TokenKind::RParen => {
                let Some((open_span, items)) = stack.pop() else {
                    return Err(CadCoreError::SexprParse {
                        line: token.span.line,
                        column: token.span.column,
                        message: "unexpected closing parenthesis ')'".to_owned(),
                    });
                };
                Sexpr::List {
                    items,
                    span: open_span,
                }
            }
            TokenKind::Symbol(text) => Sexpr::Atom {
                value: SexprAtom::Symbol(text.clone()),
                span: token.span,
            },
            TokenKind::QuotedString(text) => Sexpr::Atom {
                value: SexprAtom::QuotedString(text.clone()),
                span: token.span,
            },
        };
        if let Some((_, parent_items)) = stack.last_mut() {
            parent_items.push(node);
        } else {
            top_level.push(node);
        }
    }

    if let Some((unclosed_span, _)) = stack.last() {
        return Err(CadCoreError::SexprParse {
            line: unclosed_span.line,
            column: unclosed_span.column,
            message: "unclosed opening parenthesis '('".to_owned(),
        });
    }

    Ok(top_level)
}

/// Parses a single top-level KiCad S-expression document.
pub fn parse_sexpr(input: &str) -> CadCoreResult<Sexpr> {
    let mut forms = parse_sexpr_stream(input)?;
    if forms.is_empty() {
        return Err(CadCoreError::SexprParse {
            line: 1,
            column: 1,
            message: "empty S-expression input".to_owned(),
        });
    }
    if forms.len() > 1 {
        let extra_span = forms[1].span();
        return Err(CadCoreError::SexprParse {
            line: extra_span.line,
            column: extra_span.column,
            message: "unexpected trailing top-level S-expression".to_owned(),
        });
    }
    Ok(forms.swap_remove(0))
}

/// Parses one or more top-level KiCad S-expressions (such as `.kicad_dru` rule files).
pub fn parse_sexpr_stream(input: &str) -> CadCoreResult<Vec<Sexpr>> {
    let mut lexer = Lexer::new(input);
    let tokens = lexer.tokenize()?;
    parse_tokens(&tokens)
}

/// Writes an escaped double-quoted KiCad string literal directly into `out`.
fn write_escaped_quoted(text: &str, out: &mut String) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
}

/// Returns `true` if `text` can be emitted verbatim as an unquoted S-expression symbol.
fn is_safe_unquoted_symbol(text: &str) -> bool {
    !text.is_empty()
        && !text
            .chars()
            .any(|ch| ch.is_whitespace() || matches!(ch, '(' | ')' | '"' | '#'))
}

/// Writes a single S-expression atom directly into `out`, quoting unsafe symbols to preserve round-trip fidelity.
fn write_atom(atom: &SexprAtom, out: &mut String) {
    match atom {
        SexprAtom::Symbol(text) if is_safe_unquoted_symbol(text) => out.push_str(text),
        SexprAtom::Symbol(text) | SexprAtom::QuotedString(text) => write_escaped_quoted(text, out),
    }
}

/// Formats an S-expression node recursively with deterministic KiCad tab indentation.
fn write_sexpr(expr: &Sexpr, depth: usize, out: &mut String) {
    match expr {
        Sexpr::Atom { value, .. } => write_atom(value, out),
        Sexpr::List { items, .. } => {
            let has_nested_list = items.iter().any(|item| matches!(item, Sexpr::List { .. }));
            out.push('(');
            if !has_nested_list {
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push(' ');
                    }
                    write_sexpr(item, depth, out);
                }
                out.push(')');
                return;
            }

            let mut idx = 0;
            // Keep leading atoms (tag + scalar header arguments) on the opening line.
            while idx < items.len() {
                match &items[idx] {
                    Sexpr::Atom { value, .. } => {
                        if idx > 0 {
                            out.push(' ');
                        }
                        write_atom(value, out);
                        idx += 1;
                    }
                    Sexpr::List { .. } => break,
                }
            }

            for item in &items[idx..] {
                out.push('\n');
                for _ in 0..=depth {
                    out.push('\t');
                }
                write_sexpr(item, depth + 1, out);
            }

            out.push('\n');
            for _ in 0..depth {
                out.push('\t');
            }
            out.push(')');
        }
    }
}

/// Formats a single S-expression into deterministic canonical KiCad tab-indented text.
#[must_use]
pub fn format_sexpr(expr: &Sexpr) -> String {
    let mut out = String::new();
    write_sexpr(expr, 0, &mut out);
    out.push('\n');
    out
}

/// Formats a sequence of top-level S-expressions into deterministic canonical KiCad text.
#[must_use]
pub fn format_sexpr_stream(exprs: &[Sexpr]) -> String {
    let mut out = String::new();
    for (idx, expr) in exprs.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        write_sexpr(expr, 0, &mut out);
        out.push('\n');
    }
    out
}
