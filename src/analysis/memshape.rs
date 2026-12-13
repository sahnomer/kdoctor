//! Shape of a container's memory over one lifetime ("instance").
//!
//! The OOM hypotheses do not decide on *how fast* memory reaches the limit
//! (a fast leak and a big startup working set both reach it quickly). They
//! decide on the *shape*:
//!
//! | Shape            | Looks like                                   | Points to          |
//! |------------------|----------------------------------------------|--------------------|
//! | `SteadyGrowth`   | roughly constant slope until death           | leak               |
//! | `RampPlateau`    | fast rise, then flat for the rest of life    | working set / limit|
//! | `Saturating`     | fast rise that decelerates (concave)         | startup fill       |
//! | `Flat`           | no meaningful change                         | not memory growth  |
//! | `Irregular`      | anything else (steps, spikes, noise)         | load / bursts      |
//! | `Sparse`         | fewer than 3 samples                         | unknown            |

use super::timeseries::{LinearFit, Point, linear_fit, max, mean};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    SteadyGrowth,
    RampPlateau,
    Saturating,
    Flat,
    Irregular,
    Sparse,
}

impl Shape {
    pub const fn describe(self) -> &'static str {
        match self {
            Shape::SteadyGrowth => "grows at a steady rate until it dies",
            Shape::RampPlateau => "rises quickly, then plateaus",
            Shape::Saturating => "rises quickly and decelerates (startup fill)",
            Shape::Flat => "is flat",
            Shape::Irregular => "moves irregularly",
            Shape::Sparse => "has too few samples to judge",
        }
    }
}

/// Statistics of one container lifetime.
#[derive(Debug, Clone)]
pub struct Instance {
    pub start: f64,
    pub end: f64,
    pub first: f64,
    pub last: f64,
    pub peak: f64,
    pub samples: usize,
    pub fit: Option<LinearFit>,
    /// Seconds from start until usage first reached 90% of the peak.
    pub t90_secs: f64,
    pub shape: Shape,
}

impl Instance {
    pub fn duration(&self) -> f64 {
        self.end - self.start
    }

    /// Growth over the lifetime as a share of the peak.
    pub fn rise_share(&self) -> f64 {
        if self.peak <= 0.0 {
            0.0
        } else {
            (self.peak - self.first) / self.peak
        }
    }
}

/// Analyses one lifetime. `points` must be time-ordered.
pub fn analyse(points: &[Point]) -> Option<Instance> {
    let (first, last) = (points.first()?, points.last()?);
    let values: Vec<f64> = points.iter().map(|p| p.1).collect();
    let peak = max(&values)?;
    let min = values.iter().copied().fold(f64::INFINITY, f64::min);
    let t90 = points
        .iter()
        .find(|p| p.1 >= 0.9 * peak)
        .map_or(0.0, |p| p.0 - first.0);
    let duration = last.0 - first.0;
    let fit = linear_fit(points);
    let shape = if points.len() < 3 || duration <= 0.0 {
        Shape::Sparse
    } else if peak <= 0.0 || (peak - min) / peak < 0.1 {
        Shape::Flat
    } else {
        classify(points, peak, t90 / duration, fit)
    };
    Some(Instance {
        start: first.0,
        end: last.0,
        first: first.1,
        last: last.1,
        peak,
        samples: points.len(),
        fit,
        t90_secs: t90,
        shape,
    })
}

fn classify(points: &[Point], peak: f64, t90_frac: f64, fit: Option<LinearFit>) -> Shape {
    let (t0, t1) = (points[0].0, points[points.len() - 1].0);
    let mid = t0 + (t1 - t0) / 2.0;
    // Average slope of each half of the lifetime.
    let slope = |a: f64, b: f64| -> Option<f64> {
        let seg: Vec<Point> = points
            .iter()
            .copied()
            .filter(|p| p.0 >= a && p.0 <= b)
            .collect();
        if seg.len() >= 3 {
            linear_fit(&seg).map(|f| f.slope)
        } else if seg.len() == 2 {
            Some((seg[1].1 - seg[0].1) / (seg[1].0 - seg[0].0))
        } else {
            None
        }
    };
    // With few samples, use consecutive increments instead of halves.
    let (early, late) = if points.len() <= 4 {
        let incs: Vec<f64> = points
            .windows(2)
            .map(|w| (w[1].1 - w[0].1) / (w[1].0 - w[0].0).max(1e-9))
            .collect();
        let n = incs.len();
        (
            mean(&incs[..n.div_ceil(2)]).unwrap_or(0.0),
            mean(&incs[n / 2..]).unwrap_or(0.0),
        )
    } else {
        (slope(t0, mid).unwrap_or(0.0), slope(mid, t1).unwrap_or(0.0))
    };
    let total_rise = peak - points[0].1;
    let late_values: Vec<f64> = points.iter().filter(|p| p.0 >= mid).map(|p| p.1).collect();
    let late_rise =
        max(&late_values).unwrap_or(peak) - late_values.first().copied().unwrap_or(peak);
    let linear = fit.is_some_and(|f| f.slope > 0.0 && f.r2 >= 0.85);

    if t90_frac <= 0.5 && late_rise <= 0.15 * total_rise.max(f64::EPSILON) {
        return Shape::RampPlateau;
    }
    if early > 0.0 && late < 0.45 * early {
        return Shape::Saturating;
    }
    if linear && t90_frac >= 0.6 && late > 0.0 {
        return Shape::SteadyGrowth;
    }
    Shape::Irregular
}

/// Coefficient of variation of instance durations (only full lifetimes).
pub fn duration_cv(instances: &[Instance]) -> Option<f64> {
    let d: Vec<f64> = instances.iter().map(Instance::duration).collect();
    if d.len() < 3 {
        return None;
    }
    super::timeseries::coefficient_of_variation(&d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pts(step: f64, values: &[f64]) -> Vec<Point> {
        values
            .iter()
            .enumerate()
            .map(|(i, v)| (i as f64 * step, *v))
            .collect()
    }

    #[test]
    fn steady_growth_is_a_leak_shape_even_when_short() {
        // Live lab: ~1 MiB/s, OOMKilled ~210s after every start.
        let i = analyse(&pts(30.0, &[50.0, 80.0, 111.0, 139.0, 169.0, 196.0, 225.0])).unwrap();
        assert_eq!(i.shape, Shape::SteadyGrowth);
        assert!(i.duration() < 300.0);
        // Four samples at a coarser step still read as steady growth.
        let i = analyse(&pts(60.0, &[50.0, 111.0, 169.0, 225.0])).unwrap();
        assert_eq!(i.shape, Shape::SteadyGrowth);
    }

    #[test]
    fn startup_fill_plateaus_or_decelerates() {
        let plateau = analyse(&pts(
            30.0,
            &[40.0, 175.0, 181.0, 180.0, 183.0, 182.0, 180.0],
        ))
        .unwrap();
        assert_eq!(plateau.shape, Shape::RampPlateau);
        let concave = analyse(&pts(30.0, &[41.0, 112.0, 128.0])).unwrap();
        assert_eq!(concave.shape, Shape::Saturating);
    }

    #[test]
    fn flat_and_sparse() {
        assert_eq!(
            analyse(&pts(60.0, &[430.0, 432.0, 428.0, 431.0]))
                .unwrap()
                .shape,
            Shape::Flat
        );
        assert_eq!(analyse(&pts(60.0, &[66.0])).unwrap().shape, Shape::Sparse);
    }
}
