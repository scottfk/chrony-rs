//! `samplefilt.c`: the filter of NTP and refclock samples (`filter` and refclocks'
//! median filters), which selects the samples closest to the median and combines
//! them into one.

use crate::ntp::NtpSample;
use crate::util::Timespec;
use crate::{cconv, debug_log, local, regress, util};

const MIN_SAMPLES: i32 = 1;
const MAX_SAMPLES: i32 = 256;

/// `SPF_Instance`.
#[derive(Debug)]
pub struct SampleFilter {
    min_samples: i32,
    max_samples: i32,
    index: i32,
    used: i32,
    last: i32,
    avg_var_n: i32,
    avg_var: f64,
    max_var: f64,
    combine_ratio: f64,
    samples: Vec<NtpSample>,
    selected: Vec<i32>,
    x_data: Vec<f64>,
    y_data: Vec<f64>,
    w_data: Vec<f64>,
}

impl SampleFilter {
    /// `SPF_CreateInstance()`.
    pub fn new(min_samples: i32, max_samples: i32, max_dispersion: f64, combine_ratio: f64) -> SampleFilter {
        let min_samples = min_samples.clamp(MIN_SAMPLES, MAX_SAMPLES);
        let max_samples = max_samples.clamp(MIN_SAMPLES, MAX_SAMPLES).max(min_samples);
        let n = max_samples as usize;
        let precision = local::get_sys_precision_as_quantum();
        SampleFilter {
            min_samples,
            max_samples,
            index: -1,
            used: 0,
            last: -1,
            // Set the first estimate to the system precision
            avg_var_n: 0,
            avg_var: precision * precision,
            max_var: max_dispersion * max_dispersion,
            combine_ratio: cconv::clamp(0.0, combine_ratio, 1.0),
            samples: vec![NtpSample::default(); n],
            selected: vec![0; n],
            x_data: vec![0.0; n],
            y_data: vec![0.0; n],
            w_data: vec![0.0; n],
        }
    }

    /// `check_sample()`: whether the sample times are strictly increasing.
    fn check_sample(&self, sample: &NtpSample) -> bool {
        if self.used <= 0 {
            return true;
        }

        if util::compare_timespecs(&self.samples[self.last as usize].time, &sample.time) >= 0 {
            debug_log!("filter non-increasing sample time ", util::timespec_to_string(&sample.time));
            return false;
        }

        true
    }

    /// `SPF_AccumulateSample()`.
    pub fn accumulate_sample(&mut self, sample: &NtpSample) -> bool {
        if !self.check_sample(sample) {
            return false;
        }

        self.index += 1;
        self.index %= self.max_samples;
        self.last = self.index;
        if self.used < self.max_samples {
            self.used += 1;
        }

        self.samples[self.index as usize] = *sample;

        debug_log!(
            "filter sample ",
            self.index,
            " t=",
            util::timespec_to_string(&sample.time),
            " offset=",
            crate::msg::f(c"%.9f", sample.offset),
            " peer_disp=",
            crate::msg::f(c"%.9f", sample.peer_dispersion)
        );
        true
    }

    /// `SPF_GetLastSample()`.
    pub fn get_last_sample(&self) -> Option<NtpSample> {
        (self.last >= 0).then(|| self.samples[self.last as usize])
    }

    /// `SPF_GetNumberOfSamples()`.
    pub fn get_number_of_samples(&self) -> i32 {
        self.used
    }

    /// `SPF_GetMaxSamples()`.
    pub fn get_max_samples(&self) -> i32 {
        self.max_samples
    }

    /// `SPF_GetAvgSampleDispersion()`.
    pub fn get_avg_sample_dispersion(&self) -> f64 {
        self.avg_var.sqrt()
    }

    /// `drop_samples()`.
    fn drop_samples(&mut self, keep_last: bool) {
        self.index = -1;
        self.used = 0;
        if !keep_last {
            self.last = -1;
        }
    }

    /// `SPF_DropSamples()`.
    pub fn drop_all_samples(&mut self) {
        self.drop_samples(false);
    }

    /// `select_samples()`: the number of samples selected into `selected`.
    fn select_samples(&mut self) -> i32 {
        if self.used < self.min_samples {
            return 0;
        }

        let used = self.used as usize;
        let mut j: usize;

        // With 4 or more samples, select those that have peer dispersion smaller
        // than 1.5x of the minimum dispersion
        if self.used > 4 {
            let mut min_dispersion = self.samples[0].peer_dispersion;
            for s in &self.samples[1..used] {
                if min_dispersion > s.peer_dispersion {
                    min_dispersion = s.peer_dispersion;
                }
            }

            j = 0;
            for i in 0..used {
                if self.samples[i].peer_dispersion <= 1.5 * min_dispersion {
                    self.selected[j] = i as i32;
                    j += 1;
                }
            }
        } else {
            j = 0;
        }

        if j < 4 {
            // Select all samples
            j = 0;
            while j < used {
                self.selected[j] = j as i32;
                j += 1;
            }
        }

        // And sort their indices by offset (glibc's qsort() is a stable merge sort)
        let samples = &self.samples;
        self.selected[..j].sort_by(|&a, &b| {
            let (s1, s2) = (&samples[a as usize], &samples[b as usize]);
            if s1.offset < s2.offset {
                std::cmp::Ordering::Less
            } else if s1.offset > s2.offset {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        });

        // Select samples closest to the median
        let from: i32 = if j > 2 {
            let from = cconv::f64_to_i32(j as f64 * (1.0 - self.combine_ratio) / 2.0);
            from.clamp(1, (j as i32 - 1) / 2)
        } else {
            0
        };

        let to = j as i32 - from;

        // Mark unused samples and sort the rest by their time

        let o = self.used - self.index - 1;
        let sel = &mut self.selected;

        let mut i = 0;
        while i < from {
            sel[i as usize] = -1;
            i += 1;
        }
        while i < to {
            sel[i as usize] = (sel[i as usize] + o) % self.used;
            i += 1;
        }
        while i < self.used {
            sel[i as usize] = -1;
            i += 1;
        }

        for i in from..to {
            let mut j = sel[i as usize];
            sel[i as usize] = -1;
            while j != -1 && sel[j as usize] != j {
                std::mem::swap(&mut sel[j as usize], &mut j);
            }
        }

        let mut j = 0;
        for i in 0..used {
            if sel[i] != -1 {
                sel[j] = (sel[i] + self.used - o) % self.used;
                j += 1;
            }
        }

        assert!(j > 0 && j as i32 <= self.max_samples);

        j as i32
    }

    /// `combine_selected_samples()`.
    fn combine_selected_samples(&mut self, n: i32) -> Option<NtpSample> {
        let n_u = n as usize;
        let last_sample = self.samples[self.selected[n_u - 1] as usize];

        // Prepare data
        for i in 0..n_u {
            let sample = &self.samples[self.selected[i] as usize];

            self.x_data[i] = util::diff_timespecs_to_double(&sample.time, &last_sample.time);
            self.y_data[i] = sample.offset;
            self.w_data[i] = sample.peer_dispersion;
        }

        // Calculate mean offset and interval since the last sample
        let (mut mean_x, mut mean_y) = (0.0, 0.0);
        for i in 0..n_u {
            mean_x += self.x_data[i];
            mean_y += self.y_data[i];
        }
        mean_x /= n as f64;
        mean_y /= n as f64;

        let (mut var, mut disp, dof);
        if n >= 4 {
            // Set y axis to the mean sample time
            for x in &mut self.x_data[..n_u] {
                *x -= mean_x;
            }

            // Make a linear fit and use the estimated standard deviation of the
            // intercept as dispersion
            let r = regress::weighted_regression(&self.x_data, &self.y_data, &self.w_data, n_u);
            var = r.s2;
            disp = r.sb0;
            dof = n - 2;
        } else if n >= 2 {
            disp = 0.0;
            for y in &self.y_data[..n_u] {
                disp += (y - mean_y) * (y - mean_y);
            }
            var = disp / (n - 1) as f64;
            disp = var.sqrt();
            dof = n - 1;
        } else {
            var = self.avg_var;
            disp = var.sqrt();
            dof = 1;
        }

        // Avoid working with zero dispersion
        if var < 1e-20 {
            var = 1e-20;
            disp = var.sqrt();
        }

        // Drop the sample if the variance is larger than the maximum
        if self.max_var > 0.0 && var > self.max_var {
            debug_log!(
                "filter dispersion too large disp=",
                crate::msg::f(c"%.9f", var.sqrt()),
                " max=",
                crate::msg::f(c"%.9f", self.max_var.sqrt())
            );
            return None;
        }

        let mut prev_avg_var = self.avg_var;

        // Update the exponential moving average of the variance
        if self.avg_var_n > 50 {
            self.avg_var += dof as f64 / (dof as f64 + 50.0) * (var - self.avg_var);
        } else {
            self.avg_var = (self.avg_var * self.avg_var_n as f64 + var * dof as f64) / (dof + self.avg_var_n) as f64;
            if self.avg_var_n == 0 {
                prev_avg_var = self.avg_var;
            }
            self.avg_var_n += dof;
        }

        // Use the long-term average of variance instead of the estimated value
        // unless it is significantly smaller in order to reduce the noise in
        // sourcestats weights
        if var * dof as f64 / regress::get_chi2_coef(dof) < prev_avg_var {
            disp = self.avg_var.sqrt() * disp / var.sqrt();
        }

        let (mut mean_peer_dispersion, mut mean_root_dispersion, mut mean_peer_delay, mut mean_root_delay) =
            (0.0, 0.0, 0.0, 0.0);

        for i in 0..n_u {
            let sample = &self.samples[self.selected[i] as usize];

            mean_peer_dispersion += sample.peer_dispersion;
            mean_root_dispersion += sample.root_dispersion;
            mean_peer_delay += sample.peer_delay;
            mean_root_delay += sample.root_delay;
        }

        mean_peer_dispersion /= n as f64;
        mean_root_dispersion /= n as f64;
        mean_peer_delay /= n as f64;
        mean_root_delay /= n as f64;

        Some(NtpSample {
            time: util::add_double_to_timespec(&last_sample.time, mean_x),
            offset: mean_y,
            peer_dispersion: cconv::max(disp, mean_peer_dispersion),
            root_dispersion: cconv::max(disp, mean_root_dispersion),
            peer_delay: mean_peer_delay,
            root_delay: mean_root_delay,
        })
    }

    /// `SPF_GetFilteredSample()`.
    pub fn get_filtered_sample(&mut self) -> Option<NtpSample> {
        let n = self.select_samples();

        debug_log!("selected ", n, " from ", self.used, " samples");

        if n < 1 {
            return None;
        }

        let sample = self.combine_selected_samples(n)?;

        self.drop_samples(true);

        Some(sample)
    }

    /// `get_first_last()`.
    fn get_first_last(&self) -> Option<(usize, usize)> {
        if self.last < 0 {
            return None;
        }

        // Always slew the last sample as it may be returned even if no new samples
        // were accumulated
        if self.used > 0 { Some((0, self.used as usize - 1)) } else { Some((self.last as usize, self.last as usize)) }
    }

    /// `SPF_SlewSamples()`.
    pub fn slew_samples(&mut self, when: &Timespec, dfreq: f64, doffset: f64) {
        let Some((first, last)) = self.get_first_last() else {
            return;
        };

        for s in &mut self.samples[first..=last] {
            let (t, delta_time) = util::adjust_timespec(&s.time, when, dfreq, doffset);
            s.time = t;
            s.offset -= delta_time;
        }
    }

    /// `SPF_CorrectOffset()`.
    pub fn correct_offset(&mut self, doffset: f64) {
        let Some((first, last)) = self.get_first_last() else {
            return;
        };

        for s in &mut self.samples[first..=last] {
            s.offset -= doffset;
        }
    }

    /// `SPF_AddDispersion()`.
    pub fn add_dispersion(&mut self, dispersion: f64) {
        for s in &mut self.samples[..self.used as usize] {
            s.peer_dispersion += dispersion;
            s.root_dispersion += dispersion;
        }
    }
}
