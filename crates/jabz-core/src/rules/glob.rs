//! Minimal shell-style globs for `user`, `unit` and `cgroup` matches:
//! `*` (any run of characters, including `/`), `?` (one character) and
//! `a|b` alternatives. Everything else is literal.

/// A compiled glob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Glob {
    alternatives: Vec<Vec<char>>,
}

impl Glob {
    /// Compiles `pattern`.
    pub fn new(pattern: &str) -> Self {
        Self {
            alternatives: pattern
                .split('|')
                .map(|a| a.trim().chars().collect())
                .collect(),
        }
    }

    /// True if the whole of `text` matches one alternative.
    pub fn matches(&self, text: &str) -> bool {
        let t: Vec<char> = text.chars().collect();
        self.alternatives.iter().any(|p| matches(p, &t))
    }

    /// True for a pattern that matches anything (`*`).
    pub fn is_any(&self) -> bool {
        self.alternatives.iter().any(|p| p == &['*'])
    }
}

/// Iterative wildcard match with single-star backtracking (linear-ish, no
/// recursion, so hostile patterns cannot blow the stack).
fn matches(p: &[char], t: &[char]) -> bool {
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::Glob;

    #[test]
    fn globs() {
        assert!(Glob::new("*").matches(""));
        assert!(Glob::new("*").is_any());
        assert!(Glob::new("alice").matches("alice"));
        assert!(!Glob::new("alice").matches("alice2"));
        assert!(Glob::new("ali?e").matches("alice"));
        assert!(Glob::new("app-*.scope").matches("app-firefox-123.scope"));
        assert!(!Glob::new("app-*.scope").matches("app-firefox.service"));
        assert!(Glob::new("/user.slice/*").matches("/user.slice/user-1000.slice/x.scope"));
        assert!(Glob::new("alice|bob").matches("bob"));
        assert!(!Glob::new("alice|bob").matches("carol"));
        assert!(Glob::new("*a*b*c*").matches("xxaxxbxxc"));
        assert!(!Glob::new("*a*b*c*").matches("xxaxxcxxb"));
    }
}
