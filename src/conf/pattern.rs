//! PCRE-compatible patterns: the `regex` crate (linear time) when it accepts the pattern, else `fancy-regex`
//! (backtracking: look-around, backreferences) — classic compiles every pattern with PCRE, so both kinds occur.

use std::borrow::Cow;

#[derive(Debug, Clone)]
pub enum Pattern {
    Fast(regex::Regex),
    Fancy(fancy_regex::Regex),
}

/// Capture groups of a match: index → text, plus named groups (classic `$1`…`$9`, `$name`).
#[derive(Debug, Default, Clone)]
pub struct Caps {
    pub groups: Vec<Option<String>>,
    pub named: Vec<(String, Option<String>)>,
}

impl Pattern {
    /// Compiles a PCRE pattern; `(?<n>…)` named groups and `(?i)` (for `~*`) are handled.
    pub fn new(pat: &str, caseless: bool) -> Result<Pattern, String> {
        let p: Cow<str> = if pat.contains("(?<") && !pat.contains("(?<=") && !pat.contains("(?<!") {
            Cow::Owned(pat.replace("(?<", "(?P<"))
        } else {
            Cow::Borrowed(pat)
        };
        let full = if caseless { format!("(?i){p}") } else { p.into_owned() };
        match regex::Regex::new(&full) {
            Ok(r) => Ok(Pattern::Fast(r)),
            Err(_) => fancy_regex::Regex::new(&full).map(Pattern::Fancy).map_err(|e| format!("pcre \"{pat}\": {e}")),
        }
    }

    pub fn is_match(&self, s: &str) -> bool {
        match self {
            Pattern::Fast(r) => r.is_match(s),
            // A backtracking limit error counts as no match (PCRE: PCRE_ERROR_MATCHLIMIT → classic logs, no match).
            Pattern::Fancy(r) => r.is_match(s).unwrap_or(false),
        }
    }

    pub fn captures(&self, s: &str) -> Option<Caps> {
        match self {
            Pattern::Fast(r) => {
                let c = r.captures(s)?;
                let groups = (0..c.len()).map(|i| c.get(i).map(|m| m.as_str().to_string())).collect();
                let named = r.capture_names().flatten().map(|n| (n.to_string(), c.name(n).map(|m| m.as_str().to_string()))).collect();
                Some(Caps { groups, named })
            }
            Pattern::Fancy(r) => {
                let c = r.captures(s).ok()??;
                let groups = (0..c.len()).map(|i| c.get(i).map(|m| m.as_str().to_string())).collect();
                let named = r.capture_names().flatten().map(|n| (n.to_string(), c.name(n).map(|m| m.as_str().to_string()))).collect();
                Some(Caps { groups, named })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookahead_and_named() {
        let p = Pattern::new("^/api/v1/admin/forms/(?!export$)[^/]+$", false).unwrap();
        assert!(matches!(p, Pattern::Fancy(_)));
        assert!(p.is_match("/api/v1/admin/forms/abc"));
        assert!(!p.is_match("/api/v1/admin/forms/export"));
        let n = Pattern::new("^/(?<lang>en|vi)/(.*)$", true).unwrap();
        let c = n.captures("/EN/x").unwrap();
        assert_eq!(c.groups[2].as_deref(), Some("x"));
        assert_eq!(c.named[0], ("lang".to_string(), Some("EN".to_string())));
    }
}
