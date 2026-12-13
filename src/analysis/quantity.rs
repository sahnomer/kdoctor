//! Kubernetes resource quantity parsing (`512Mi`, `250m`, `1.5G`, `1e3`).

use k8s_openapi::apimachinery::pkg::api::resource::Quantity;

/// Parses a quantity into its base unit (bytes for memory, cores for CPU).
pub fn parse(q: &str) -> Option<f64> {
    let q = q.trim();
    if q.is_empty() {
        return None;
    }
    const SUFFIXES: &[(&str, f64)] = &[
        ("Ki", 1024.0),
        ("Mi", 1024.0 * 1024.0),
        ("Gi", 1024.0 * 1024.0 * 1024.0),
        ("Ti", 1024f64 * 1024.0 * 1024.0 * 1024.0),
        ("Pi", 1024f64 * 1024.0 * 1024.0 * 1024.0 * 1024.0),
        ("Ei", 1024f64 * 1024.0 * 1024.0 * 1024.0 * 1024.0 * 1024.0),
        ("n", 1e-9),
        ("u", 1e-6),
        ("m", 1e-3),
        ("k", 1e3),
        ("M", 1e6),
        ("G", 1e9),
        ("T", 1e12),
        ("P", 1e15),
        ("E", 1e18),
    ];
    for (suffix, mult) in SUFFIXES {
        if let Some(num) = q.strip_suffix(suffix) {
            // `1E3` is an exponent, not exa: only treat E as a suffix when what
            // remains is a plain number.
            if let Ok(n) = num.parse::<f64>() {
                return Some(n * mult);
            }
        }
    }
    q.parse::<f64>().ok()
}

/// Memory quantity in bytes.
pub fn bytes(q: &Quantity) -> Option<f64> {
    parse(&q.0)
}

/// CPU quantity in cores.
pub fn cores(q: &Quantity) -> Option<f64> {
    parse(&q.0)
}

/// Human-readable binary size: `512Mi`, `1.5Gi`.
pub fn format_bytes(bytes: f64) -> String {
    const UNITS: &[&str] = &["", "Ki", "Mi", "Gi", "Ti"];
    let mut v = bytes;
    let mut unit = 0;
    while v.abs() >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    if (v - v.round()).abs() < 0.05 {
        format!("{:.0}{}", v, UNITS[unit])
    } else {
        format!("{:.1}{}", v, UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_quantities() {
        assert_eq!(parse("512Mi"), Some(512.0 * 1024.0 * 1024.0));
        assert_eq!(parse("250m"), Some(0.25));
        assert_eq!(parse("2"), Some(2.0));
        assert_eq!(parse("1G"), Some(1e9));
        assert_eq!(parse("1e3"), Some(1000.0));
        assert_eq!(parse("1E3"), Some(1000.0));
        assert_eq!(parse("bogus"), None);
    }

    #[test]
    fn formats_bytes() {
        assert_eq!(format_bytes(512.0 * 1024.0 * 1024.0), "512Mi");
        assert_eq!(format_bytes(1.5 * 1024.0 * 1024.0 * 1024.0), "1.5Gi");
        assert_eq!(format_bytes(100.0), "100");
    }
}
