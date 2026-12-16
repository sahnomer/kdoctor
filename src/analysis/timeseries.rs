//! Small, dependency-free time-series statistics used by diagnostic rules.

/// A `(unix_seconds, value)` sample.
pub type Point = (f64, f64);

/// Least-squares fit `y = slope * x + intercept` with goodness of fit.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LinearFit {
    /// Units per second.
    pub slope: f64,
    pub intercept: f64,
    /// Coefficient of determination in `[0, 1]`.
    pub r2: f64,
}

/// Fits a line through the points. Needs at least 3 points with varying x.
pub fn linear_fit(points: &[Point]) -> Option<LinearFit> {
    if points.len() < 3 {
        return None;
    }
    let n = points.len() as f64;
    let mean_x = points.iter().map(|p| p.0).sum::<f64>() / n;
    let mean_y = points.iter().map(|p| p.1).sum::<f64>() / n;
    let (mut sxx, mut sxy, mut syy) = (0.0, 0.0, 0.0);
    for &(x, y) in points {
        sxx += (x - mean_x).powi(2);
        sxy += (x - mean_x) * (y - mean_y);
        syy += (y - mean_y).powi(2);
    }
    if sxx == 0.0 {
        return None;
    }
    let slope = sxy / sxx;
    let r2 = if syy == 0.0 {
        1.0
    } else {
        (sxy * sxy) / (sxx * syy)
    };
    Some(LinearFit {
        slope,
        intercept: mean_y - slope * mean_x,
        r2,
    })
}

/// Splits a series at sudden drops (container restarts): a sample lower than
/// `drop_ratio` × the previous one starts a new segment.
pub fn split_on_resets(points: &[Point], drop_ratio: f64) -> Vec<&[Point]> {
    let mut segments = Vec::new();
    let mut start = 0;
    for i in 1..points.len() {
        if points[i].1 < points[i - 1].1 * drop_ratio {
            segments.push(&points[start..i]);
            start = i;
        }
    }
    if start < points.len() {
        segments.push(&points[start..]);
    }
    segments
}

pub fn mean(values: &[f64]) -> Option<f64> {
    (!values.is_empty()).then(|| values.iter().sum::<f64>() / values.len() as f64)
}

pub fn median(values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let mut v = values.to_vec();
    v.sort_by(f64::total_cmp);
    let mid = v.len() / 2;
    Some(if v.len().is_multiple_of(2) {
        (v[mid - 1] + v[mid]) / 2.0
    } else {
        v[mid]
    })
}

pub fn max(values: &[f64]) -> Option<f64> {
    values.iter().copied().max_by(f64::total_cmp)
}

/// Standard deviation / mean. Low values (< ~0.15) mean "flat".
pub fn coefficient_of_variation(values: &[f64]) -> Option<f64> {
    let m = mean(values)?;
    if m == 0.0 {
        return None;
    }
    let var = values.iter().map(|v| (v - m).powi(2)).sum::<f64>() / values.len() as f64;
    Some(var.sqrt() / m.abs())
}

/// Peak divided by median: how spiky a series is.
pub fn peak_to_median(values: &[f64]) -> Option<f64> {
    let med = median(values)?;
    (med > 0.0).then(|| max(values).unwrap_or(0.0) / med)
}

/// Pearson correlation of two series joined on nearest timestamps
/// (within `tolerance_secs`). Needs at least 4 joined samples.
pub fn correlation(a: &[Point], b: &[Point], tolerance_secs: f64) -> Option<f64> {
    let joined: Vec<(f64, f64)> = a
        .iter()
        .filter_map(|&(ta, va)| {
            b.iter()
                .min_by(|x, y| (x.0 - ta).abs().total_cmp(&(y.0 - ta).abs()))
                .filter(|(tb, _)| (tb - ta).abs() <= tolerance_secs)
                .map(|&(_, vb)| (va, vb))
        })
        .collect();
    if joined.len() < 4 {
        return None;
    }
    let n = joined.len() as f64;
    let ma = joined.iter().map(|p| p.0).sum::<f64>() / n;
    let mb = joined.iter().map(|p| p.1).sum::<f64>() / n;
    let (mut cov, mut va, mut vb) = (0.0, 0.0, 0.0);
    for &(x, y) in &joined {
        cov += (x - ma) * (y - mb);
        va += (x - ma).powi(2);
        vb += (y - mb).powi(2);
    }
    (va > 0.0 && vb > 0.0).then(|| cov / (va.sqrt() * vb.sqrt()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pts(values: &[f64]) -> Vec<Point> {
        values
            .iter()
            .enumerate()
            .map(|(i, v)| (i as f64 * 60.0, *v))
            .collect()
    }

    #[test]
    fn fits_perfect_line() {
        let fit = linear_fit(&pts(&[1.0, 2.0, 3.0, 4.0])).unwrap();
        assert!((fit.slope - 1.0 / 60.0).abs() < 1e-9);
        assert!((fit.r2 - 1.0).abs() < 1e-9);
        assert!(linear_fit(&pts(&[1.0, 2.0])).is_none());
    }

    #[test]
    fn splits_at_restarts() {
        let p = pts(&[100.0, 200.0, 300.0, 20.0, 80.0]);
        let segs = split_on_resets(&p, 0.5);
        assert_eq!(segs.len(), 2);
        assert_eq!(segs[0].len(), 3);
        assert_eq!(segs[1].len(), 2);
    }

    #[test]
    fn flat_series_has_low_cv_and_spike_has_high_peak_ratio() {
        assert!(coefficient_of_variation(&[42.0, 44.0, 41.0, 43.0]).unwrap() < 0.05);
        assert!(peak_to_median(&[40.0, 42.0, 41.0, 130.0, 125.0, 43.0]).unwrap() > 2.5);
        assert_eq!(median(&[3.0, 1.0, 2.0, 4.0]), Some(2.5));
    }

    #[test]
    fn correlation_detects_co_movement() {
        let a = pts(&[1.0, 2.0, 3.0, 4.0, 5.0]);
        let b = pts(&[10.0, 20.0, 30.0, 40.0, 50.0]);
        let c = pts(&[50.0, 40.0, 30.0, 20.0, 10.0]);
        assert!(correlation(&a, &b, 1.0).unwrap() > 0.99);
        assert!(correlation(&a, &c, 1.0).unwrap() < -0.99);
        assert!(correlation(&a, &[], 1.0).is_none());
    }
}
