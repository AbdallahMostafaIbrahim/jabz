//! Human units in rule files: durations (`30s`, `1h30m`), sizes (`2GiB`),
//! rates (`10MB/s`) and percentages (`50%`), plus their canonical display.

use crate::protocol::Metric;

/// Longest duration accepted anywhere in a rule (7 days).
pub const MAX_DURATION_MS: u64 = 7 * 24 * 3600 * 1000;

/// Parses `500ms`, `30s`, `5m`, `2h`, `1d`, or a sum like `1h30m`. A bare
/// `0` is accepted; other bare numbers are refused because the unit would
/// be a guess.
pub fn parse_duration_ms(s: &str) -> Result<u64, String> {
    let t = s.trim();
    if t == "0" {
        return Ok(0);
    }
    if t.is_empty() {
        return Err("empty duration (expected e.g. \"30s\")".into());
    }
    let bad =
        || format!("invalid duration {s:?} (expected e.g. \"500ms\", \"30s\", \"5m\", \"1h30m\")");
    let mut total: f64 = 0.0;
    let mut rest = t;
    while !rest.is_empty() {
        let num_len = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        if num_len == 0 {
            return Err(bad());
        }
        let n: f64 = rest[..num_len].parse().map_err(|_| bad())?;
        rest = rest[num_len..].trim_start();
        let unit_len = rest
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(rest.len());
        let factor = match &rest[..unit_len] {
            "ms" => 1.0,
            "s" | "sec" | "secs" => 1000.0,
            "m" | "min" | "mins" => 60_000.0,
            "h" | "hr" | "hrs" => 3_600_000.0,
            "d" => 86_400_000.0,
            "" => return Err(format!("{} (missing unit after {n})", bad())),
            _ => return Err(bad()),
        };
        total += n * factor;
        rest = rest[unit_len..].trim_start();
    }
    if !total.is_finite() || total > MAX_DURATION_MS as f64 {
        return Err(format!("duration {s:?} is longer than 7 days"));
    }
    Ok(total.round() as u64)
}

/// Canonical form: `0s`, `500ms`, `30s`, `5m`, `1h30m`, `2d`.
pub fn format_duration_ms(ms: u64) -> String {
    if ms == 0 {
        return "0s".into();
    }
    if ms % 1000 != 0 {
        if ms < 1000 {
            return format!("{ms}ms");
        }
        return format!("{}s", trim_float(ms as f64 / 1000.0));
    }
    let mut s = ms / 1000;
    let mut out = String::new();
    for (unit, len) in [("d", 86_400), ("h", 3600), ("m", 60), ("s", 1)] {
        if s >= len {
            out.push_str(&format!("{}{unit}", s / len));
            s %= len;
        }
    }
    out
}

fn trim_float(v: f64) -> String {
    let s = format!("{v:.2}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    s.to_owned()
}

/// Parses a size into bytes: `512`, `4096B`, `10KB` (10^3), `10KiB` (2^10),
/// `10K` (= KiB, as in `ps`), up to `TB` / `TiB`.
pub fn parse_size(s: &str) -> Result<f64, String> {
    let t = s.trim();
    let split = t
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(t.len());
    let n: f64 = t[..split]
        .parse()
        .map_err(|_| format!("invalid size {s:?} (expected e.g. \"512MiB\" or \"2GB\")"))?;
    let unit = t[split..].trim();
    let factor = match unit.to_ascii_lowercase().as_str() {
        "" | "b" => 1.0,
        "kb" => 1e3,
        "mb" => 1e6,
        "gb" => 1e9,
        "tb" => 1e12,
        "k" | "kib" => 1024.0,
        "m" | "mib" => 1024.0 * 1024.0,
        "g" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "t" | "tib" => 1024.0f64.powi(4),
        _ => {
            return Err(format!(
                "unknown size unit {unit:?} in {s:?} (use B, KB, MB, GB, TB, KiB, MiB, GiB, TiB)"
            ))
        }
    };
    Ok(n * factor)
}

/// Parses a rate into bytes/s: `10MB/s`, `512KiB/s`, `100/s`.
pub fn parse_rate(s: &str) -> Result<f64, String> {
    let t = s.trim();
    let Some(size) = t.strip_suffix("/s") else {
        return Err(format!(
            "invalid rate {s:?} (expected a size per second, e.g. \"10MB/s\")"
        ));
    };
    parse_size(size)
}

/// Parses `50%` or `50` into 50.0.
pub fn parse_pct(s: &str) -> Result<f64, String> {
    let t = s.trim();
    let n = t.strip_suffix('%').unwrap_or(t).trim();
    n.parse::<f64>()
        .map_err(|_| format!("invalid percentage {s:?} (expected e.g. \"50%\")"))
}

/// Parses a threshold for `metric` from its TOML spelling (a number in base
/// units, or a string with units).
pub fn parse_metric_value(metric: Metric, v: &toml::Value) -> Result<f64, String> {
    let n = match v {
        toml::Value::Integer(i) => *i as f64,
        toml::Value::Float(f) => *f,
        toml::Value::String(s) => match metric {
            Metric::Rss => parse_size(s)?,
            Metric::CpuPct | Metric::RssPct => parse_pct(s)?,
            Metric::IoReadBps | Metric::IoWriteBps => parse_rate(s)?,
            Metric::Threads | Metric::Fds => {
                s.trim().parse::<u64>().map(|n| n as f64).map_err(|_| {
                    format!("invalid count {s:?} for {metric} (expected an integer)")
                })?
            }
        },
        other => {
            return Err(format!(
                "expected a number or a string with units, found {}",
                other.type_str()
            ))
        }
    };
    if !n.is_finite() || n < 0.0 {
        return Err(format!("threshold must be a non-negative number, got {n}"));
    }
    if metric == Metric::RssPct && n > 100.0 {
        return Err(format!("rss_pct is a share of RAM (0..100), got {n}"));
    }
    Ok(n)
}

/// Bytes with binary units, e.g. `2GiB`, `1.5MiB`, `512B`.
pub fn format_bytes(b: f64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = b;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    format!("{}{}", trim_float(v), UNITS[i])
}

/// Canonical display of a value of `metric`: `2GiB`, `50%`, `10MiB/s`, `128`.
pub fn format_metric_value(metric: Metric, v: f64) -> String {
    match metric {
        Metric::Rss => format_bytes(v),
        Metric::CpuPct | Metric::RssPct => format!("{}%", trim_float(v)),
        Metric::IoReadBps | Metric::IoWriteBps => format!("{}/s", format_bytes(v)),
        Metric::Threads | Metric::Fds => trim_float(v),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration_ms("0"), Ok(0));
        assert_eq!(parse_duration_ms("0s"), Ok(0));
        assert_eq!(parse_duration_ms("500ms"), Ok(500));
        assert_eq!(parse_duration_ms("30s"), Ok(30_000));
        assert_eq!(parse_duration_ms("1.5s"), Ok(1500));
        assert_eq!(parse_duration_ms("5m"), Ok(300_000));
        assert_eq!(parse_duration_ms("1h30m"), Ok(5_400_000));
        assert_eq!(parse_duration_ms(" 2h 5s "), Ok(7_205_000));
        assert!(parse_duration_ms("30")
            .unwrap_err()
            .contains("missing unit"));
        assert!(parse_duration_ms("5x").is_err());
        assert!(parse_duration_ms("").is_err());
        assert!(parse_duration_ms("s").is_err());
        assert!(parse_duration_ms("8d").unwrap_err().contains("7 days"));
        for ms in [0, 500, 1500, 30_000, 300_000, 5_400_000, 90_061_000] {
            assert_eq!(parse_duration_ms(&format_duration_ms(ms)), Ok(ms), "{ms}");
        }
        assert_eq!(format_duration_ms(5_400_000), "1h30m");
    }

    #[test]
    fn sizes_rates_pcts() {
        assert_eq!(parse_size("2GiB"), Ok(2.0 * 1024.0 * 1024.0 * 1024.0));
        assert_eq!(parse_size("2gb"), Ok(2e9));
        assert_eq!(parse_size("10K"), Ok(10240.0));
        assert_eq!(parse_size("512"), Ok(512.0));
        assert!(parse_size("2GiBs").is_err());
        assert!(parse_size("GiB").is_err());
        assert_eq!(parse_rate("10MB/s"), Ok(1e7));
        assert!(parse_rate("10MB").unwrap_err().contains("per second"));
        assert_eq!(parse_pct("50%"), Ok(50.0));
        assert_eq!(parse_pct("12.5"), Ok(12.5));
        assert!(parse_pct("lots").is_err());
    }

    #[test]
    fn metric_values() {
        use toml::Value as V;
        assert_eq!(
            parse_metric_value(Metric::Rss, &V::String("1KiB".into())),
            Ok(1024.0)
        );
        assert_eq!(parse_metric_value(Metric::Rss, &V::Integer(5)), Ok(5.0));
        assert_eq!(
            parse_metric_value(Metric::CpuPct, &V::String("250%".into())),
            Ok(250.0)
        );
        assert!(parse_metric_value(Metric::RssPct, &V::Float(150.0)).is_err());
        assert!(parse_metric_value(Metric::Fds, &V::String("1.5".into())).is_err());
        assert!(parse_metric_value(Metric::Rss, &V::Boolean(true)).is_err());
        assert!(parse_metric_value(Metric::Rss, &V::Integer(-1)).is_err());
        assert_eq!(format_metric_value(Metric::Rss, 2147483648.0), "2GiB");
        assert_eq!(format_metric_value(Metric::IoWriteBps, 1536.0), "1.5KiB/s");
        assert_eq!(format_metric_value(Metric::CpuPct, 80.0), "80%");
        assert_eq!(format_metric_value(Metric::Fds, 1000.0), "1000");
    }
}
