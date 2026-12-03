//! `/proc/<pid>/statm` parser: memory usage measured in pages.

use crate::error::{Error, Result};

/// `/proc/<pid>/statm`. All values are in pages (see [`super::page_size`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Statm {
    /// Total virtual memory (VmSize).
    pub size: u64,
    /// Resident set size: pages currently in RAM (VmRSS).
    pub resident: u64,
    /// Resident pages backed by a file or shared memory (RssFile + RssShmem).
    pub shared: u64,
    /// Program text (code).
    pub text: u64,
    /// Data + stack.
    pub data: u64,
}

/// Parses the content of `/proc/<pid>/statm`.
pub fn parse_statm(s: &str) -> Result<Statm> {
    let v: Vec<u64> = s
        .split_ascii_whitespace()
        .map(|x| x.parse::<u64>())
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| Error::parse("statm", "non-numeric field"))?;
    if v.len() < 6 {
        return Err(Error::parse(
            "statm",
            format!("expected 7 fields, got {}", v.len()),
        ));
    }
    Ok(Statm {
        size: v[0],
        resident: v[1],
        shared: v[2],
        text: v[3],
        data: v[5],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_statm() {
        let m = parse_statm("821 417 353 5 0 103 0\n").unwrap();
        assert_eq!(m.size, 821);
        assert_eq!(m.resident, 417);
        assert_eq!(m.shared, 353);
        assert_eq!(m.text, 5);
        assert_eq!(m.data, 103);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_statm("").is_err());
        assert!(parse_statm("1 2 3").is_err());
        assert!(parse_statm("1 2 x 4 5 6 7").is_err());
    }
}
