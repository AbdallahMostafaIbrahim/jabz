//! UID → user-name cache backed by `/etc/passwd`.
//!
//! Resolving names through NSS (`getpwuid_r`) per process per sweep would be
//! slow and could block on network directories, so Jabz reads the local
//! passwd file once and re-reads it at most every [`RELOAD_INTERVAL`] when an
//! unknown UID shows up. Unknown UIDs are shown as the number.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Minimum time between re-reads of the passwd file.
pub const RELOAD_INTERVAL: Duration = Duration::from_secs(10);

/// Cached UID → name map.
#[derive(Debug)]
pub struct UserCache {
    path: PathBuf,
    names: HashMap<u32, String>,
    loaded_at: Option<Instant>,
}

impl Default for UserCache {
    fn default() -> Self {
        Self::new("/etc/passwd")
    }
}

/// Parses passwd-format text (`name:pw:uid:gid:gecos:home:shell`).
pub fn parse_passwd(s: &str) -> HashMap<u32, String> {
    let mut out = HashMap::new();
    for line in s.lines() {
        if line.starts_with('#') {
            continue;
        }
        let mut f = line.split(':');
        let (Some(name), Some(_), Some(uid)) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        if let Ok(uid) = uid.parse::<u32>() {
            if !name.is_empty() {
                out.entry(uid).or_insert_with(|| name.to_owned());
            }
        }
    }
    out
}

impl UserCache {
    /// A cache backed by the passwd file at `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            names: HashMap::new(),
            loaded_at: None,
        }
    }

    fn reload(&mut self) {
        // A missing or unreadable file just means no names.
        if let Ok(text) = std::fs::read_to_string(&self.path) {
            self.names = parse_passwd(&text);
        }
        self.loaded_at = Some(Instant::now());
    }

    /// The user name for `uid`, or the number as text.
    pub fn name(&mut self, uid: u32) -> String {
        if let Some(n) = self.names.get(&uid) {
            return n.clone();
        }
        let stale = self
            .loaded_at
            .map_or(true, |t| t.elapsed() >= RELOAD_INTERVAL);
        if stale {
            self.reload();
            if let Some(n) = self.names.get(&uid) {
                return n.clone();
            }
        }
        uid.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_passwd() {
        let m = parse_passwd(
            "root:x:0:0:root:/root:/bin/bash\n# c\nbad\nalice:x:1000:1000::/h:/bin/sh\n:x:5:5\n",
        );
        assert_eq!(m.get(&0).map(String::as_str), Some("root"));
        assert_eq!(m.get(&1000).map(String::as_str), Some("alice"));
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn missing_file_falls_back_to_numbers() {
        let mut c = UserCache::new("/nonexistent/passwd");
        assert_eq!(c.name(1234), "1234");
    }
}
