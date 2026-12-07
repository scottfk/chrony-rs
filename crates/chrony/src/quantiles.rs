//! `quantiles.c`: estimation of quantiles of a stream of values with stochastic
//! steps, each quantile estimated `repeat` times and the median of the estimates
//! taken. Like C, the steps use glibc's shared `random()`.

use crate::{regress, sys, util};

/// `MAX_REPEAT`: the maximum number of repeated estimates for stabilization.
const MAX_REPEAT: i32 = 64;

#[derive(Debug, Clone, Copy)]
struct Quantile {
    est: f64,
    step: f64,
    sign: i32,
}

/// `QNT_Instance`.
#[derive(Debug, Clone)]
pub struct Quantiles {
    quants: Vec<Quantile>,
    repeat: i32,
    q: i32,
    min_k: i32,
    min_step: f64,
    neg_step_limit: f64,
    n_set: i32,
}

impl Quantiles {
    /// `QNT_CreateInstance()`.
    pub fn new(min_k: i32, max_k: i32, q: i32, repeat: i32, large_step_delay: i32, min_step: f64) -> Quantiles {
        assert!(
            q >= 2
                && min_k <= max_k
                && min_k >= 1
                && max_k < q
                && (1..=MAX_REPEAT).contains(&repeat)
                && min_step > 0.0
                && large_step_delay >= 0
        );

        let n_quants = (max_k - min_k + 1) * repeat;
        let mut inst = Quantiles {
            quants: vec![Quantile { est: 0.0, step: 0.0, sign: 0 }; n_quants as usize],
            repeat,
            q,
            min_k,
            min_step,
            neg_step_limit: -large_step_delay as f64 * min_step,
            n_set: 0,
        };
        inst.reset();

        // Seed the random number generator, which will not be isolated from other
        // instances and other random() users
        let mut seed = [0u8; size_of::<libc::c_long>()];
        util::get_random_bytes(&mut seed);
        sys::srandom(libc::c_long::from_ne_bytes(seed) as u32);

        inst
    }

    /// `QNT_Reset()`.
    pub fn reset(&mut self) {
        self.n_set = 0;
        for q in self.quants.iter_mut() {
            q.est = 0.0;
            q.step = self.min_step;
            q.sign = 1;
        }
    }

    /// `insert_initial_value()`.
    fn insert_initial_value(&mut self, value: f64) {
        let r = self.repeat as usize;
        let n_quants = self.quants.len();
        assert!((self.n_set as usize) * r < n_quants);

        // Keep the initial estimates repeated and ordered
        let mut i = self.n_set as usize;
        while i > 0 && self.quants[(i - 1) * r].est > value {
            for j in 0..r {
                self.quants[i * r + j].est = self.quants[(i - 1) * r].est;
            }
            i -= 1;
        }

        for j in 0..r {
            self.quants[i * r + j].est = value;
        }
        self.n_set += 1;

        // Duplicate the largest value in unset quantiles
        for i in (self.n_set as usize) * r..n_quants {
            self.quants[i].est = self.quants[i - 1].est;
        }
    }

    /// `QNT_Accumulate()`.
    pub fn accumulate(&mut self, value: f64) {
        // Initialise the estimates with first received values
        if (self.n_set * self.repeat) < self.quants.len() as i32 {
            self.insert_initial_value(value);
            return;
        }

        for i in 0..self.quants.len() {
            let p = (i as i32 / self.repeat + self.min_k) as f64 / self.q as f64;
            let rand = sys::random() as f64 / ((1u32 << 31) - 1) as f64;
            update_estimate(&mut self.quants[i], value, p, rand, self.min_step, self.neg_step_limit);
        }
    }

    /// `QNT_GetMinK()`.
    pub fn min_k(&self) -> i32 {
        self.min_k
    }

    /// `QNT_GetMaxK()`.
    pub fn max_k(&self) -> i32 {
        self.min_k + (self.quants.len() as i32 / self.repeat) - 1
    }

    /// `QNT_GetMinStep()`.
    pub fn min_step(&self) -> f64 {
        self.min_step
    }

    /// `QNT_GetQuantile()`.
    pub fn quantile(&self, k: i32) -> f64 {
        assert!(k >= self.min_k && ((k - self.min_k) * self.repeat) < self.quants.len() as i32);
        let r = self.repeat as usize;
        let base = (k - self.min_k) as usize * r;
        let mut estimates = [0.0f64; MAX_REPEAT as usize];
        for i in 0..r {
            estimates[i] = self.quants[base + i].est;
        }
        regress::find_median_of(&estimates[..r])
    }
}

/// `update_estimate()`.
fn update_estimate(quantile: &mut Quantile, value: f64, p: f64, rand: f64, min_step: f64, neg_step_limit: f64) {
    if value >= quantile.est {
        if rand < (1.0 - p) {
            return;
        }
        quantile.step += if quantile.sign > 0 { min_step } else { -min_step };
        quantile.est += if quantile.step > min_step { quantile.step } else { min_step };
        if quantile.est > value {
            quantile.step += value - quantile.est;
            quantile.est = value + min_step / 4.0;
        }
        if quantile.sign < 0 && quantile.step > min_step {
            quantile.step = min_step;
        }
        quantile.sign = 1;
    } else {
        if rand < p {
            return;
        }
        quantile.step += if quantile.sign < 0 { min_step } else { -min_step };
        quantile.est -= if quantile.step > min_step { quantile.step } else { min_step };
        if quantile.est < value {
            quantile.step += quantile.est - value;
            quantile.est = value - min_step / 4.0;
        }
        if quantile.sign > 0 && quantile.step > min_step {
            quantile.step = min_step;
        }
        quantile.sign = -1;
    }

    if quantile.step < neg_step_limit {
        quantile.step = neg_step_limit;
    }
}
