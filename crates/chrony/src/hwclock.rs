//! `hwclock.c`: tracking of a hardware clock (a PHC) relative to the local clock
//! from readings, filtered by their delay and fitted by a robust regression.

use crate::local::{self, HandlerId};
use crate::quantiles::Quantiles;
use crate::util::{self, Timespec};
use crate::{cconv, debug_log, regress};
use std::cell::RefCell;
use std::rc::Rc;

/// Minimum and maximum number of samples per clock.
const MIN_SAMPLES: i32 = 2;
const MAX_SAMPLES: i32 = 64;

/// Maximum acceptable frequency offset of the clock.
const MAX_FREQ_OFFSET: f64 = 2.0 / 3.0;

/// Quantiles for filtering readings by delay.
const DELAY_QUANT_MIN_K: i32 = 1;
const DELAY_QUANT_MAX_K: i32 = 2;
const DELAY_QUANT_Q: i32 = 10;
const DELAY_QUANT_REPEAT: i32 = 7;
const DELAY_QUANT_LARGE_STEP_DELAY: i32 = 1000;
const DELAY_QUANT_MIN_STEP: f64 = 1.0e-9;

/// Three timestamps of a reading: local before, hardware, local after.
pub type Reading = [Timespec; 3];

#[derive(Debug)]
struct Inner {
    /// HW and local reference timestamp.
    hw_ref: Timespec,
    local_ref: Timespec,
    /// Samples stored as intervals (uncorrected for frequency error) relative to
    /// local_ref and hw_ref.
    x_data: Vec<f64>,
    y_data: Vec<f64>,
    min_samples: i32,
    max_samples: i32,
    n_samples: i32,
    /// Maximum error of the last sample.
    last_err: f64,
    /// Minimum interval between samples.
    min_separation: f64,
    /// Expected precision of readings.
    precision: f64,
    /// Whether the offset and frequency values are valid.
    valid_coefs: bool,
    /// Estimated offset and frequency of HW clock relative to local clock.
    offset: f64,
    frequency: f64,
    /// Estimated quantiles of reading delay.
    delay_quants: Quantiles,
}

/// `HCL_Instance`; dropping it is `HCL_DestroyInstance()`.
#[derive(Debug)]
pub struct HwClock {
    inner: Rc<RefCell<Inner>>,
    handler: HandlerId,
}

/// The results of `HCL_ProcessReadings()`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProcessedReadings {
    pub hw_ts: Timespec,
    pub local_ts: Timespec,
    pub err: f64,
    pub quality: i32,
}

impl HwClock {
    /// `HCL_CreateInstance()`.
    pub fn new(min_samples: i32, max_samples: i32, min_separation: f64, precision: f64) -> HwClock {
        let min_samples = min_samples.clamp(MIN_SAMPLES, MAX_SAMPLES);
        let max_samples = max_samples.clamp(MIN_SAMPLES, MAX_SAMPLES).max(min_samples);

        let inner = Rc::new(RefCell::new(Inner {
            hw_ref: Timespec::default(),
            local_ref: Timespec::default(),
            x_data: vec![0.0; max_samples as usize],
            y_data: vec![0.0; max_samples as usize],
            min_samples,
            max_samples,
            n_samples: 0,
            last_err: 0.0,
            min_separation,
            precision,
            valid_coefs: false,
            offset: 0.0,
            frequency: 0.0,
            delay_quants: Quantiles::new(
                DELAY_QUANT_MIN_K,
                DELAY_QUANT_MAX_K,
                DELAY_QUANT_Q,
                DELAY_QUANT_REPEAT,
                DELAY_QUANT_LARGE_STEP_DELAY,
                DELAY_QUANT_MIN_STEP,
            ),
        }));

        let c = Rc::clone(&inner);
        let handler = local::add_parameter_change_handler(Rc::new(move |_raw, cooked, dfreq, doffset, _change| {
            handle_slew(&mut c.borrow_mut(), cooked, dfreq, doffset);
        }));

        HwClock { inner, handler }
    }

    /// `HCL_NeedsNewSample()`.
    pub fn needs_new_sample(&self, now: &Timespec) -> bool {
        let c = self.inner.borrow();
        c.n_samples == 0 || util::diff_timespecs_to_double(now, &c.local_ref).abs() >= c.min_separation
    }

    /// `HCL_ProcessReadings()`.
    pub fn process_readings(&self, tss: &[Reading]) -> Option<ProcessedReadings> {
        let n_readings = tss.len();
        if n_readings < 1 {
            return None;
        }

        // Work out the current correction multiplier needed to get cooked delays
        let ts1 = local::cook_time(&tss[0][0], false).0;
        let ts2 = local::cook_time(&tss[n_readings - 1][2], false).0;
        let freq = if util::compare_timespecs(&tss[0][0], &tss[n_readings - 1][2]) < 0 {
            util::diff_timespecs_to_double(&ts1, &ts2)
                / util::diff_timespecs_to_double(&tss[0][0], &tss[n_readings - 1][2])
        } else {
            1.0
        };

        let mut min_delay = 0.0;
        let mut min_reading = 0;
        {
            let mut c = self.inner.borrow_mut();
            for (i, ts) in tss.iter().enumerate() {
                let delay = freq * util::diff_timespecs_to_double(&ts[2], &ts[0]);

                if delay < 0.0 {
                    // Step in the middle of a reading?
                    debug_log!("Bad reading delay=", crate::msg::f(c"%e", delay));
                    return None;
                }

                if i == 0 || min_delay > delay {
                    min_delay = delay;
                    min_reading = i;
                }

                c.delay_quants.accumulate(delay);
            }
        }

        let local_prec = local::get_sys_precision_as_quantum();

        let (precision, mut low_delay, mut high_delay) = {
            let c = self.inner.borrow();
            let q = &c.delay_quants;
            (c.precision, q.quantile(q.min_k()) - q.min_step() / 2.0, q.quantile(q.max_k()) + q.min_step() / 2.0)
        };
        low_delay = cconv::min(low_delay, high_delay);
        high_delay = cconv::max(high_delay, low_delay + local_prec);

        // Combine readings with delay in the expected interval
        let (mut combined, mut delay_sum, mut hw_sum, mut local_sum) = (0, 0.0, 0.0, 0.0);
        for ts in tss {
            let raw_delay = util::diff_timespecs_to_double(&ts[2], &ts[0]);
            let delay = freq * raw_delay;

            if delay < low_delay || delay > high_delay {
                continue;
            }

            delay_sum += delay;
            hw_sum += util::diff_timespecs_to_double(&ts[1], &tss[0][1]);
            local_sum += util::diff_timespecs_to_double(&ts[0], &tss[0][0]) + raw_delay / 2.0;
            combined += 1;
        }

        debug_log!(
            "Combined ",
            combined,
            " readings lo=",
            crate::msg::f(c"%e", low_delay),
            " hi=",
            crate::msg::f(c"%e", high_delay)
        );

        if combined > 0 {
            return Some(ProcessedReadings {
                hw_ts: util::add_double_to_timespec(&tss[0][1], hw_sum / combined as f64),
                local_ts: util::add_double_to_timespec(&tss[0][0], local_sum / combined as f64),
                err: cconv::max(delay_sum / combined as f64 / 2.0, precision),
                quality: 2,
            });
        }

        // Indicate acceptable quality of the reading with minimum delay if its
        // interval does not contain the current offset predicted from previous
        // samples, or a new sample is needed to get the tracking working
        let hw_ts = tss[min_reading][1];
        let local_ts = util::add_double_to_timespec(&tss[min_reading][0], min_delay / freq / 2.0);
        let err = cconv::max(min_delay / 2.0, precision);

        let mut pred_err = 0.0;
        let ts1 = local::cook_time(&local_ts, false).0;
        let quality = match self.cook_time(&hw_ts) {
            None => 1,
            Some((ts2, _)) => {
                pred_err = util::diff_timespecs_to_double(&ts1, &ts2);
                if pred_err > err { 1 } else { 0 }
            }
        };

        debug_log!(
            "Min-delay reading err=",
            crate::msg::f(c"%e", err),
            " prerr=",
            crate::msg::f(c"%e", pred_err),
            " ql=",
            quality
        );

        Some(ProcessedReadings { hw_ts, local_ts, err, quality })
    }

    /// `HCL_AccumulateSample()`.
    pub fn accumulate_sample(&self, hw_ts: &Timespec, local_ts: &Timespec, err: f64) {
        let local_freq = 1.0 - local::read_absolute_frequency() / 1.0e6;

        let mut c = self.inner.borrow_mut();
        let c = &mut *c;

        // Shift old samples
        if c.n_samples != 0 {
            if c.n_samples >= c.max_samples {
                c.n_samples -= 1;
            }

            let hw_delta = util::diff_timespecs_to_double(hw_ts, &c.hw_ref);
            let local_delta = util::diff_timespecs_to_double(local_ts, &c.local_ref) / local_freq;

            if hw_delta <= 0.0 || local_delta < c.min_separation / 2.0 {
                c.n_samples = 0;
                debug_log!("HW clock reset interval=", crate::msg::f(c"%f", local_delta));
            }

            for i in (c.max_samples - c.n_samples) as usize..c.max_samples as usize {
                c.y_data[i - 1] = c.y_data[i] - hw_delta;
                c.x_data[i - 1] = c.x_data[i] - local_delta;
            }
        }

        c.n_samples += 1;
        c.hw_ref = *hw_ts;
        c.local_ref = *local_ts;
        c.last_err = err;

        // Get new coefficients
        let first = (c.max_samples - c.n_samples) as usize;
        let r =
            regress::find_best_robust_regression(&c.x_data[first..], &c.y_data[first..], c.n_samples as usize, 1.0e-10);
        c.valid_coefs = r.is_some();
        let Some(r) = r else {
            debug_log!("HW clock needs more samples");
            return;
        };
        c.offset = r.b0;
        let raw_freq = r.b1;

        c.frequency = raw_freq / local_freq;

        // Drop unneeded samples
        if c.n_samples > c.min_samples {
            c.n_samples -= (r.best_start as i32).min(c.n_samples - c.min_samples);
        }

        // If the fit doesn't cross the error interval of the last sample, or the
        // frequency is not sane, drop all samples and start again
        if c.offset.abs() > err || (c.frequency - 1.0).abs() > MAX_FREQ_OFFSET {
            debug_log!("HW clock reset");
            c.n_samples = 0;
            c.valid_coefs = false;
        }

        debug_log!(
            "HW clock samples=",
            c.n_samples,
            " offset=",
            crate::msg::f(c"%e", c.offset),
            " freq=",
            crate::msg::f(c"%e", c.frequency - 1.0),
            " raw_freq=",
            crate::msg::f(c"%e", raw_freq - 1.0),
            " err=",
            crate::msg::f(c"%e", err),
            " ref_diff=",
            crate::msg::f(c"%e", util::diff_timespecs_to_double(&c.hw_ref, &c.local_ref))
        );
    }

    /// `HCL_CookTime()`: the cooked time and the error of the last sample.
    pub fn cook_time(&self, raw: &Timespec) -> Option<(Timespec, f64)> {
        let c = self.inner.borrow();
        if !c.valid_coefs {
            return None;
        }

        let elapsed = util::diff_timespecs_to_double(raw, &c.hw_ref);
        let offset = elapsed / c.frequency - c.offset;
        let cooked = util::add_double_to_timespec(&c.local_ref, offset);

        // For now, just return the error of the last sample
        Some((cooked, c.last_err))
    }
}

impl Drop for HwClock {
    fn drop(&mut self) {
        local::remove_parameter_change_handler(self.handler);
    }
}

/// `handle_slew()`.
fn handle_slew(c: &mut Inner, cooked: &Timespec, dfreq: f64, doffset: f64) {
    if c.n_samples != 0 {
        c.local_ref = util::adjust_timespec(&c.local_ref, cooked, dfreq, doffset).0;
    }
    if c.valid_coefs {
        c.frequency /= 1.0 - dfreq;
    }
}
