//! classic-syntax configuration reader: tokenizer + directive tree + `include` expansion.
//!
//! Follows the reference parser: words are separated by whitespace, `;` ends a directive, `{`…`}` opens a block,
//! `#` starts a comment outside quotes, "…" / '…' quote a word (backslash escapes `"`, `'`, `\`, and keeps any other
//! escaped char with its backslash, like the classic server), `${var}` may contain braces. `include` (glob, relative to the prefix
//! directory) is expanded in place at parse time, so the tree is what `classic -T` shows.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// One directive: `name arg… ;` or `name arg… { block }`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Directive {
    pub name: String,
    pub args: Vec<String>,
    pub block: Option<Vec<Directive>>,
    pub file: Arc<str>,
    pub line: usize,
}

impl Directive {
    pub fn arg(&self, i: usize) -> Option<&str> {
        self.args.get(i).map(String::as_str)
    }
    pub fn children(&self) -> &[Directive] {
        self.block.as_deref().unwrap_or(&[])
    }
    pub fn at(&self) -> String {
        format!("{}:{}", self.file, self.line)
    }
}

#[derive(Debug)]
pub struct ParseError {
    pub file: String,
    pub line: usize,
    pub msg: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} in {}:{}", self.msg, self.file, self.line)
    }
}

impl std::error::Error for ParseError {}

#[derive(Debug, PartialEq)]
enum Tok {
    Word(String),
    Semi,
    Open,
    Close,
}

struct Lexer<'a> {
    src: &'a [u8],
    pos: usize,
    line: usize,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self {
        Lexer { src: src.as_bytes(), pos: 0, line: 1 }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let c = self.peek()?;
        self.pos += 1;
        if c == b'\n' {
            self.line += 1;
        }
        Some(c)
    }

    /// Next token and the line it starts on; Ok(None) at end of input.
    fn next(&mut self) -> Result<Option<(Tok, usize)>, String> {
        loop {
            match self.peek() {
                None => return Ok(None),
                Some(c) if c.is_ascii_whitespace() => {
                    self.bump();
                }
                Some(b'#') => {
                    while let Some(c) = self.bump() {
                        if c == b'\n' {
                            break;
                        }
                    }
                }
                Some(_) => break,
            }
        }
        let line = self.line;
        let c = self.peek().expect("peeked above");
        match c {
            b';' => {
                self.bump();
                Ok(Some((Tok::Semi, line)))
            }
            b'{' => {
                self.bump();
                Ok(Some((Tok::Open, line)))
            }
            b'}' => {
                self.bump();
                Ok(Some((Tok::Close, line)))
            }
            b'"' | b'\'' => {
                self.bump();
                let mut out = Vec::new();
                loop {
                    match self.bump() {
                        None => return Err("unexpected end of file, expecting closing quote".into()),
                        Some(b'\\') => match self.bump() {
                            Some(e @ (b'"' | b'\'' | b'\\')) => out.push(e),
                            Some(b'n') => out.push(b'\n'),
                            Some(b'r') => out.push(b'\r'),
                            Some(b't') => out.push(b'\t'),
                            Some(e) => {
                                out.push(b'\\');
                                out.push(e);
                            }
                            None => return Err("unexpected end of file in escape".into()),
                        },
                        Some(q) if q == c => break,
                        Some(o) => out.push(o),
                    }
                }
                match self.peek() {
                    None | Some(b';' | b'{' | b'}') => {}
                    Some(n) if n.is_ascii_whitespace() => {}
                    // classic accepts `if ($a = "x")`: a `)` right after a quoted word ends it and is dropped
                    // (the reference implementation: need_space + ')'); the if parser then sees no closing paren on it.
                    Some(b')') => {
                        self.bump();
                    }
                    Some(n) => return Err(format!("unexpected \"{}\" after quoted string", n as char)),
                }
                Ok(Some((Tok::Word(String::from_utf8_lossy(&out).into_owned()), line)))
            }
            _ => {
                let mut out = Vec::new();
                let mut var_brace = false;
                while let Some(ch) = self.peek() {
                    if var_brace {
                        out.push(ch);
                        self.bump();
                        if ch == b'}' {
                            var_brace = false;
                        }
                        continue;
                    }
                    if ch.is_ascii_whitespace() || ch == b';' || ch == b'{' || ch == b'}' {
                        // `${name}`: the brace belongs to the variable, not a block.
                        if ch == b'{' && out.last() == Some(&b'$') {
                            var_brace = true;
                            out.push(ch);
                            self.bump();
                            continue;
                        }
                        break;
                    }
                    if ch == b'\\' {
                        self.bump();
                        if let Some(e) = self.bump() {
                            if !matches!(e, b'"' | b'\'' | b'\\' | b';' | b'{' | b'}' | b' ') {
                                out.push(b'\\');
                            }
                            out.push(e);
                        }
                        continue;
                    }
                    out.push(ch);
                    self.bump();
                }
                Ok(Some((Tok::Word(String::from_utf8_lossy(&out).into_owned()), line)))
            }
        }
    }
}

/// Parses `path` and every file it includes. `prefix` resolves relative include paths (classic: the conf prefix).
pub fn parse_file(path: &Path, prefix: &Path) -> Result<Vec<Directive>, ParseError> {
    let mut stack = Vec::new();
    parse_file_inner(path, prefix, &mut stack)
}

fn parse_file_inner(path: &Path, prefix: &Path, stack: &mut Vec<PathBuf>) -> Result<Vec<Directive>, ParseError> {
    let canon = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if stack.contains(&canon) {
        return Err(ParseError { file: path.display().to_string(), line: 0, msg: "include loop".into() });
    }
    let src = std::fs::read_to_string(path).map_err(|e| ParseError { file: path.display().to_string(), line: 0, msg: format!("cannot read: {e}") })?;
    stack.push(canon);
    let res = parse_str(&src, &path.display().to_string(), prefix, stack);
    stack.pop();
    res
}

/// Parses configuration text (admin API validation, tests).
pub fn parse_text(src: &str, name: &str, prefix: &Path) -> Result<Vec<Directive>, ParseError> {
    parse_str(src, name, prefix, &mut Vec::new())
}

fn parse_str(src: &str, name: &str, prefix: &Path, stack: &mut Vec<PathBuf>) -> Result<Vec<Directive>, ParseError> {
    let file: Arc<str> = name.into();
    let mut lx = Lexer::new(src);
    let err = |line: usize, msg: String| ParseError { file: name.to_string(), line, msg };
    let mut frames: Vec<(Option<Directive>, Vec<Directive>)> = vec![(None, Vec::new())];
    let mut words: Vec<String> = Vec::new();
    let mut start_line = 0;
    loop {
        let tok = lx.next().map_err(|m| err(lx.line, m))?;
        match tok {
            None => {
                if !words.is_empty() {
                    return Err(err(lx.line, "unexpected end of file, expecting \";\" or \"}\"".into()));
                }
                if frames.len() != 1 {
                    return Err(err(lx.line, "unexpected end of file, expecting \"}\"".into()));
                }
                return Ok(frames.pop().expect("root frame").1);
            }
            Some((Tok::Word(w), line)) => {
                if words.is_empty() {
                    start_line = line;
                }
                words.push(w);
            }
            Some((Tok::Semi, line)) => {
                if words.is_empty() {
                    return Err(err(line, "unexpected \";\"".into()));
                }
                let name_ = words.remove(0);
                let args = std::mem::take(&mut words);
                if name_ == "include" && args.len() == 1 {
                    let mut inc = Vec::new();
                    for p in expand_include(&args[0], prefix).map_err(|m| err(start_line, m))? {
                        if p.extension().is_some_and(|e| ["json", "yaml", "yml"].iter().any(|x| e.eq_ignore_ascii_case(x))) {
                            inc.extend(super::json::load_any(&p, prefix)?);
                        } else {
                            inc.extend(parse_file_inner(&p, prefix, stack)?);
                        }
                    }
                    frames.last_mut().expect("frame").1.extend(inc);
                } else {
                    let d = Directive { name: name_, args, block: None, file: file.clone(), line: start_line };
                    frames.last_mut().expect("frame").1.push(d);
                }
            }
            Some((Tok::Open, line)) => {
                if words.is_empty() {
                    return Err(err(line, "unexpected \"{\"".into()));
                }
                let name_ = words.remove(0);
                let args = std::mem::take(&mut words);
                let d = Directive { name: name_, args, block: None, file: file.clone(), line: start_line };
                frames.push((Some(d), Vec::new()));
            }
            Some((Tok::Close, line)) => {
                if !words.is_empty() || frames.len() == 1 {
                    return Err(err(line, "unexpected \"}\"".into()));
                }
                let (d, kids) = frames.pop().expect("block frame");
                let mut d = d.expect("block directive");
                d.block = Some(kids);
                frames.last_mut().expect("frame").1.push(d);
            }
        }
    }
}

/// `include` argument → matching files, sorted (glob(3) order). A pattern may match nothing; a missing literal file
/// is an error (classic: "open() … failed").
pub fn expand_include(arg: &str, prefix: &Path) -> Result<Vec<PathBuf>, String> {
    let full = if Path::new(arg).is_absolute() { PathBuf::from(arg) } else { prefix.join(arg) };
    let pat = full.to_string_lossy().into_owned();
    if !pat.contains(['*', '?', '[']) {
        if !full.exists() {
            return Err(format!("open() \"{pat}\" failed (No such file or directory)"));
        }
        return Ok(vec![full]);
    }
    let mut out: Vec<PathBuf> = glob::glob(&pat).map_err(|e| e.to_string())?.filter_map(Result::ok).filter(|p| p.is_file()).collect();
    out.sort();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Vec<Directive> {
        parse_text(s, "t", Path::new("/tmp")).unwrap()
    }

    #[test]
    fn basic_blocks_and_quotes() {
        let t = p("http { server { listen 80; location ~ \"^/a b$\" { return 301 'x;y'; } } }");
        let srv = &t[0].children()[0];
        assert_eq!(srv.children()[0].args, vec!["80"]);
        let loc = &srv.children()[1];
        assert_eq!(loc.args, vec!["~", "^/a b$"]);
        assert_eq!(loc.children()[0].args, vec!["301", "x;y"]);
    }

    #[test]
    fn var_braces_and_comments() {
        let t = p("set $a \"${host}x\"; # c\nreturn 200 ${scheme}://$host;");
        assert_eq!(t[0].args, vec!["$a", "${host}x"]);
        assert_eq!(t[1].args, vec!["200", "${scheme}://$host"]);
        assert_eq!(t[1].line, 2);
    }

    #[test]
    fn if_parens_kept_raw() {
        let t = p("if ($host ~* ^www\\.) { return 404; }");
        assert_eq!(t[0].name, "if");
        assert_eq!(t[0].args, vec!["($host", "~*", "^www\\.)"]);
    }

    #[test]
    fn quoted_then_paren() {
        let t = p("if ($m = \"POST\") { return 405; }");
        assert_eq!(t[0].args, vec!["($m", "=", "POST"]);
    }

    #[test]
    fn errors() {
        assert!(parse_text("a {", "t", Path::new("/tmp")).is_err());
        assert!(parse_text("}", "t", Path::new("/tmp")).is_err());
        assert!(parse_text("a b", "t", Path::new("/tmp")).is_err());
    }
}
