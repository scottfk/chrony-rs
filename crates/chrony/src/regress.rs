//! `regress.c`: linear regressions (weighted, with a runs test, robust and with
//! two variables) and medians, arithmetic ported operation for operation.

use crate::cconv;

/// `MAX_POINTS`.
const MAX_POINTS: usize = 64;

/// `REGRESS_RUNS_RATIO`: the ratio of the residuals tested for runs to the
/// regressed points.
pub const REGRESS_RUNS_RATIO: usize = 2;

/// `MIN_SAMPLES_FOR_REGRESS`.
pub const MIN_SAMPLES_FOR_REGRESS: usize = 3;

/// The results of `RGR_WeightedRegression()`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Regression {
    /// The y axis intercept.
    pub b0: f64,
    /// The slope.
    pub b1: f64,
    /// The variance of the data points.
    pub s2: f64,
    /// The standard deviation of the intercept.
    pub sb0: f64,
    /// The standard deviation of the slope.
    pub sb1: f64,
}

/// `RGR_WeightedRegression()`: `w` are weights (large means less reliable).
pub fn weighted_regression(x: &[f64], y: &[f64], w: &[f64], n: usize) -> Regression {
    assert!(n >= 3);

    let mut w_sum = 0.0;
    let mut u_sum = 0.0;
    for i in 0..n {
        u_sum += x[i] / w[i];
        w_sum += 1.0 / w[i];
    }
    let u = u_sum / w_sum;

    // Calculate statistics from data
    let (mut p, mut q, mut v) = (0.0, 0.0, 0.0);
    for i in 0..n {
        let ui = x[i] - u;
        p += y[i] / w[i];
        q += y[i] * ui / w[i];
        v += ui * ui / w[i];
    }

    let b1 = q / v;
    let b0 = (p / w_sum) - b1 * u;

    let mut s2 = 0.0;
    for i in 0..n {
        let diff = y[i] - b0 - b1 * x[i];
        s2 += diff * diff / w[i];
    }

    s2 /= (n - 2) as f64;

    let sb1 = (s2 / v).sqrt();
    let aa = u * sb1;
    let sb0 = (s2 / w_sum + aa * aa).sqrt();

    s2 *= n as f64 / w_sum; // Giving weighted average of variances

    Regression { b0, b1, s2, sb0, sb1 }
}

/// `RGR_GetTCoef()`: the coefficient to multiply the standard deviation by to get
/// a 99.95% confidence interval (t-distribution).
pub fn get_t_coef(dof: i32) -> f64 {
    static COEFS: [f32; 40] = [
        636.6, 31.6, 12.92, 8.61, 6.869, 5.959, 5.408, 5.041, 4.781, 4.587, 4.437, 4.318, 4.221, 4.140, 4.073, 4.015,
        3.965, 3.922, 3.883, 3.850, 3.819, 3.792, 3.768, 3.745, 3.725, 3.707, 3.690, 3.674, 3.659, 3.646, 3.633, 3.622,
        3.611, 3.601, 3.591, 3.582, 3.574, 3.566, 3.558, 3.551,
    ];

    if dof <= 40 { COEFS[(dof - 1) as usize] as f64 } else { 3.5 }
}

/// `RGR_GetChi2Coef()`: the 90% quantile of the chi-square distribution.
pub fn get_chi2_coef(dof: i32) -> f64 {
    static COEFS: [f32; 64] = [
        2.706, 4.605, 6.251, 7.779, 9.236, 10.645, 12.017, 13.362, 14.684, 15.987, 17.275, 18.549, 19.812, 21.064,
        22.307, 23.542, 24.769, 25.989, 27.204, 28.412, 29.615, 30.813, 32.007, 33.196, 34.382, 35.563, 36.741, 37.916,
        39.087, 40.256, 41.422, 42.585, 43.745, 44.903, 46.059, 47.212, 48.363, 49.513, 50.660, 51.805, 52.949, 54.090,
        55.230, 56.369, 57.505, 58.641, 59.774, 60.907, 62.038, 63.167, 64.295, 65.422, 66.548, 67.673, 68.796, 69.919,
        71.040, 72.160, 73.279, 74.397, 75.514, 76.630, 77.745, 78.860,
    ];

    if dof <= 64 { COEFS[(dof - 1) as usize] as f64 } else { 1.2 * dof as f64 }
}

/// `critical_runs`: the critical numbers of runs of residuals with the same sign
/// (5% critical region).
static CRITICAL_RUNS: [i8; 130] = [
    0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 3, 3, 4, 4, 5, 5, 5, 6, 6, 7, 7, 7, 8, 8, 9, 9, 9, 10, 10, 11, 11, 11, 12, 12, 13,
    13, 14, 14, 14, 15, 15, 16, 16, 17, 17, 18, 18, 18, 19, 19, 20, 20, 21, 21, 21, 22, 22, 23, 23, 24, 24, 25, 25, 26,
    26, 26, 27, 27, 28, 28, 29, 29, 30, 30, 30, 31, 31, 32, 32, 33, 33, 34, 34, 35, 35, 35, 36, 36, 37, 37, 38, 38, 39,
    39, 40, 40, 40, 41, 41, 42, 42, 43, 43, 44, 44, 45, 45, 46, 46, 46, 47, 47, 48, 48, 49, 49, 50, 50, 51, 51, 52, 52,
    52, 53, 53, 54, 54, 55, 55, 56,
];

/// `n_runs_from_residuals()`.
fn n_runs_from_residuals(resid: &[f64]) -> i32 {
    let mut nruns = 1;
    for i in 1..resid.len() {
        if !((resid[i - 1] < 0.0 && resid[i] < 0.0) || (resid[i - 1] > 0.0 && resid[i] > 0.0)) {
            nruns += 1;
        }
    }
    nruns
}

/// The results of `RGR_FindBestRegression()`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BestRegression {
    pub regression: Regression,
    /// The new starting index making the residuals pass the runs test.
    pub new_start: usize,
    /// The number of runs among the residuals.
    pub n_runs: i32,
    /// The degrees of freedom of the statistics.
    pub dof: i32,
}

/// `RGR_FindBestRegression()`: the regression of the last `n` points of `x`, `y`
/// and `w`, whose first `m` points (C's negative indices) may only extend the runs
/// test, keeping at least `min_samples` samples; `None` without enough points.
pub fn find_best_regression(
    x: &[f64],
    y: &[f64],
    w: &[f64],
    n: usize,
    m: usize,
    min_samples: usize,
) -> Option<BestRegression> {
    assert!(n <= MAX_POINTS);
    assert!(n * REGRESS_RUNS_RATIO < CRITICAL_RUNS.len());
    // The C arrays' index 0 is at m here
    let (n_i, m_i) = (n as isize, m as isize);
    let at = |a: &[f64], i: isize| a[(i + m_i) as usize];

    if n < MIN_SAMPLES_FOR_REGRESS {
        return None;
    }

    let mut resid = [0.0f64; MAX_POINTS * REGRESS_RUNS_RATIO];
    let mut start: isize = 0;
    let (mut a, mut b, mut u, mut v, mut w_sum);
    let mut resid_start;
    let mut nruns;
    loop {
        w_sum = 0.0;
        let mut u_sum = 0.0;
        for i in start..n_i {
            u_sum += at(x, i) / at(w, i);
            w_sum += 1.0 / at(w, i);
        }
        u = u_sum / w_sum;

        let (mut p, mut q) = (0.0, 0.0);
        v = 0.0;
        for i in start..n_i {
            let ui = at(x, i) - u;
            p += at(y, i) / at(w, i);
            q += at(y, i) * ui / at(w, i);
            v += ui * ui / at(w, i);
        }

        b = q / v;
        a = (p / w_sum) - (b * u);

        // Get residuals also for the extra samples before start
        resid_start = n_i - (n_i - start) * REGRESS_RUNS_RATIO as isize;
        if resid_start < -m_i {
            resid_start = -m_i;
        }

        for i in resid_start..n_i {
            resid[(i - resid_start) as usize] = at(y, i) - a - b * at(x, i);
        }

        // Count number of runs
        nruns = n_runs_from_residuals(&resid[..(n_i - resid_start) as usize]);

        if nruns > CRITICAL_RUNS[(n_i - resid_start) as usize] as i32
            || n_i - start <= MIN_SAMPLES_FOR_REGRESS as isize
            || n_i - start <= min_samples as isize
        {
            if start != resid_start {
                // Ignore extra samples in returned nruns
                nruns = n_runs_from_residuals(&resid[(start - resid_start) as usize..(n_i - resid_start) as usize]);
            }
            break;
        }
        // Try dropping one sample at a time until the runs test passes
        start += 1;
    }

    // Work out statistics from full dataset
    let mut ss = 0.0;
    for i in start..n_i {
        let r = resid[(i - resid_start) as usize];
        ss += r * r / at(w, i);
    }

    let npoints = n_i - start;
    ss /= (npoints - 2) as f64;
    let sb1 = (ss / v).sqrt();
    let aa = u * sb1;
    let sb0 = ((ss / w_sum) + (aa * aa)).sqrt();
    let s2 = ss * npoints as f64 / w_sum;

    Some(BestRegression {
        regression: Regression { b0: a, b1: b, s2, sb0, sb1 },
        new_start: start as usize,
        n_runs: nruns,
        dof: (npoints - 2) as i32,
    })
}

/// `find_ordered_entry_with_flags()`: the `index`th smallest element of `x`, with
/// a cut-down quicksort sorting only the partition containing the index (from
/// Numerical Recipes in C). `flags` remembers the entries known to be in their
/// sorted positions from previous calls with the same array.
fn find_ordered_entry_with_flags(x: &mut [f64], n: usize, index: usize, flags: &mut [bool]) -> f64 {
    // If this bit of the array is already sorted, simple!
    if flags[index] {
        return x[index];
    }

    // Find subrange to look at
    let (mut u, mut v) = (index as isize, index as isize);
    let n = n as isize;
    while u > 0 && !flags[u as usize] {
        u -= 1;
    }
    if flags[u as usize] {
        u += 1;
    }

    while v < n - 1 && !flags[v as usize] {
        v += 1;
    }
    if flags[v as usize] {
        v -= 1;
    }

    loop {
        if v - u < 2 {
            if x[v as usize] < x[u as usize] {
                x.swap(v as usize, u as usize);
            }
            flags[v as usize] = true;
            flags[u as usize] = true;
            return x[index];
        }
        let pivind = (u + v) >> 1;
        x.swap(u as usize, pivind as usize);
        let piv = x[u as usize]; // New value
        let mut l = u + 1;
        let mut r = v;
        loop {
            while l < v && x[l as usize] < piv {
                l += 1;
            }
            while r > 0 && x[r as usize] > piv {
                r -= 1;
            }
            if r <= l {
                break;
            }
            x.swap(l as usize, r as usize);
            l += 1;
            r -= 1;
        }
        x.swap(u as usize, r as usize);
        flags[r as usize] = true; // Pivot now in correct place
        let idx = index as isize;
        if idx == r {
            return x[r as usize];
        } else if idx < r {
            v = r - 1;
        } else {
            u = l;
        }
    }
}

/// `find_median()`: reorders `x`.
fn find_median(x: &mut [f64], n: usize) -> f64 {
    let mut flags = [false; MAX_POINTS];
    let k = n >> 1;
    if n & 1 != 0 {
        find_ordered_entry_with_flags(x, n, k, &mut flags)
    } else {
        0.5 * (find_ordered_entry_with_flags(x, n, k, &mut flags)
            + find_ordered_entry_with_flags(x, n, k - 1, &mut flags))
    }
}

/// `RGR_FindMedian()`.
pub fn find_median_of(x: &[f64]) -> f64 {
    let n = x.len();
    assert!(n > 0 && n <= MAX_POINTS);
    let mut tmp = [0.0f64; MAX_POINTS];
    tmp[..n].copy_from_slice(x);
    find_median(&mut tmp[..n], n)
}

/// `eval_robust_residual()`: the intercept minimizing the absolute value of
/// sum x_i sign(y_i - a - b x_i) for the slope `b`, and that value (Numerical
/// Recipes in C, pp. 703-704).
fn eval_robust_residual(x: &[f64], y: &[f64], n: usize, b: f64) -> (f64, f64) {
    let mut d = [0.0f64; MAX_POINTS];
    for i in 0..n {
        d[i] = y[i] - b * x[i];
    }

    let a = find_median(&mut d[..n], n);

    let mut res = 0.0;
    for i in 0..n {
        let del = y[i] - a - b * x[i];
        if del > 0.0 {
            res += x[i];
        } else if del < 0.0 {
            res -= x[i];
        }
    }

    (a, res)
}

/// The results of `RGR_FindBestRobustRegression()`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RobustRegression {
    /// The y axis intercept.
    pub b0: f64,
    /// The slope.
    pub b1: f64,
    /// The number of runs of residuals.
    pub n_runs: i32,
    /// The best starting index.
    pub best_start: usize,
}

/// `RGR_FindBestRobustRegression()`: a regression with low susceptibility to
/// outliers (roughly the median to the least squares' mean), dropping the oldest
/// points failing the runs test; `None` without enough points or a root for the
/// slope.
pub fn find_best_robust_regression(x: &[f64], y: &[f64], n: usize, tol: f64) -> Option<RobustRegression> {
    assert!(n <= MAX_POINTS);

    if n < 2 {
        return None;
    } else if n == 2 {
        // Just a straight line fit (we need this for the manual mode)
        let b1 = (y[1] - y[0]) / (x[1] - x[0]);
        let b0 = y[0] - b1 * x[0];
        return Some(RobustRegression { b0, b1, n_runs: 0, best_start: 0 });
    }

    // else at least 3 points, apply normal algorithm

    let mut start = 0;
    let mut nruns = 0;
    let mut resids = [0.0f64; MAX_POINTS];
    let (mut b0, mut b1);

    // Loop to strip oldest points that cause the regression residuals to fail
    // the number of runs test
    loop {
        let n_points = n - start;

        // Use standard least squares regression to get starting estimate
        let (mut p, mut u) = (0.0, 0.0);
        for i in start..n {
            p += y[i];
            u += x[i];
        }

        let w = n_points as f64;
        let my = p / w;
        let mx = u / w;

        let (mut xs, mut v) = (0.0, 0.0);
        for i in start..n {
            let dy = y[i] - my;
            let dx = x[i] - mx;
            xs += dy * dx;
            v += dx * dx;
        }

        let b = xs / v;
        let mut a = my - b * mx;

        let mut s2 = 0.0;
        for i in start..n {
            let resid = y[i] - a - b * x[i];
            s2 += resid * resid;
        }

        // Need to expand range of b to get a root in the interval. Estimate
        // standard deviation of b and expand range about b based on that.
        let sb = (s2 * w / v).sqrt();
        let mut incr = cconv::max(sb, tol);

        let (xp, yp) = (&x[start..], &y[start..]);
        let (mut blo, mut bhi, mut rlo, mut rhi);
        loop {
            incr *= 2.0;

            // Give up if the interval is too large
            if incr > 100.0 {
                return None;
            }

            blo = b - incr;
            bhi = b + incr;

            // We don't want 'a' yet
            (_, rlo) = eval_robust_residual(xp, yp, n_points, blo);
            (a, rhi) = eval_robust_residual(xp, yp, n_points, bhi);

            // Function values with the same sign or one zero: root not in the
            // interval (rlo, rhi)
            if rlo * rhi < 0.0 {
                break;
            }
        }

        // OK, so the root for b lies in (blo, bhi). Start bisecting
        let mut bmid;
        loop {
            bmid = 0.5 * (blo + bhi);
            if !(blo < bmid && bmid < bhi) {
                break;
            }
            let rmid;
            (a, rmid) = eval_robust_residual(xp, yp, n_points, bmid);
            if rmid == 0.0 {
                break;
            } else if rmid * rlo > 0.0 {
                blo = bmid;
                rlo = rmid;
            } else if rmid * rhi > 0.0 {
                bhi = bmid;
                rhi = rmid;
            } else {
                unreachable!();
            }
            if bhi - blo <= tol {
                break;
            }
        }

        b0 = a;
        b1 = bmid;

        // Number of runs test, but not if we're already down to the minimum
        // number of points
        if n_points == MIN_SAMPLES_FOR_REGRESS {
            break;
        }

        for i in start..n {
            resids[i] = y[i] - a - bmid * x[i];
        }

        nruns = n_runs_from_residuals(&resids[start..start + n_points]);

        if nruns > CRITICAL_RUNS[n_points] as i32 {
            break;
        }
        start += 1;
    }

    Some(RobustRegression { b0, b1, n_runs: nruns, best_start: start })
}

/// `RGR_MultipleRegress()`: the second slope of a regression with two independent
/// variables, if there are enough points and a numerically stable solution.
pub fn multiple_regress(x1: &[f64], x2: &[f64], y: &[f64], n: usize) -> Option<f64> {
    if n < 4 {
        return None;
    }

    let (mut sx1, mut sx2, mut sx1x1, mut sx1x2, mut sx2x2, mut sx1y, mut sx2y, mut sy) =
        (0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0);

    for i in 0..n {
        sx1 += x1[i];
        sx2 += x2[i];
        sx1x1 += x1[i] * x1[i];
        sx1x2 += x1[i] * x2[i];
        sx2x2 += x2[i] * x2[i];
        sx1y += x1[i] * y[i];
        sx2y += x2[i] * y[i];
        sy += y[i];
    }

    let nf = n as f64;
    let u = nf * (sx1x2 * sx1y - sx1x1 * sx2y) + sx1 * sx1 * sx2y - sx1 * sx2 * sx1y + sy * (sx2 * sx1x1 - sx1 * sx1x2);
    let v1 = nf * (sx1x2 * sx1x2 - sx1x1 * sx2x2);
    let v2 = sx1 * sx1 * sx2x2 + sx2 * sx2 * sx1x1;
    let v3 = -2.0 * sx1 * sx2 * sx1x2;
    let v = v1 + v2 + v3;

    // Check if there is a (numerically stable) solution
    if v.abs() * 1.0e10 <= -v1 + v2 + v3.abs() {
        return None;
    }

    Some(u / v)
}
