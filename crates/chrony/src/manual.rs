//! `manual.c`: manual input of the time (`chronyc settime`).

use crate::local::{self, ChangeType, HandlerId};
use crate::util::{self, Timespec};
use crate::{conf, log, reference, regress};
use std::cell::RefCell;
use std::rc::Rc;

const MIN_SAMPLE_SEPARATION: f64 = 1.0;
const MAX_SAMPLES: usize = 16;

/// A sample. More recent samples are at higher indices.
#[derive(Debug, Clone, Copy, Default)]
struct Sample {
    /// Our 'cooked' time.
    when: Timespec,
    /// Not modified by slew samples.
    orig_offset: f64,
    /// If we are fast of the supplied reference.
    offset: f64,
    /// Regression residual (sign convention given by (measured-predicted)).
    residual: f64,
}

struct State {
    enabled: bool,
    samples: Vec<Sample>,
    handler: Option<HandlerId>,
}

thread_local! {
    static STATE: RefCell<State> = const { RefCell::new(State { enabled: false, samples: Vec::new(), handler: None }) };
}

fn st<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

/// `RPT_ManualSamplesReport`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ManualSamplesReport {
    pub when: Timespec,
    pub slewed_offset: f64,
    pub orig_offset: f64,
    pub residual: f64,
}

/// `MNL_Initialise()`.
pub fn initialise() {
    let enabled = conf::with(|c| c.enable_manual != 0);
    st(|s| {
        s.enabled = enabled;
        s.samples.clear();
    });
    let id = local::add_parameter_change_handler(Rc::new(slew_samples));
    st(|s| s.handler = Some(id));
}

/// `MNL_Finalise()`.
pub fn finalise() {
    if let Some(id) = st(|s| s.handler.take()) {
        local::remove_parameter_change_handler(id);
    }
}

/// `estimate_and_set_system()`: the regression's offset, the frequency change
/// and the new absolute frequency.
fn estimate_and_set_system(now: &Timespec, offset_provided: bool, offset: f64) -> (f64, f64, f64) {
    let samples = st(|s| s.samples.clone());
    let n_samples = samples.len();
    let mut agos = [0.0; MAX_SAMPLES];
    let mut offsets = [0.0; MAX_SAMPLES];
    let mut freq = 0.0;
    let skew = 0.099999999; // All 9's when printed to log file
    let mut found_freq = false;

    let mut b0 = if offset_provided { offset } else { 0.0 };
    let mut b1 = 0.0;

    if n_samples > 1 {
        for i in 0..n_samples {
            agos[i] = util::diff_timespecs_to_double(&samples[n_samples - 1].when, &samples[i].when);
            offsets[i] = samples[i].offset;
        }

        if let Some(r) = regress::find_best_robust_regression(&agos, &offsets, n_samples, 1.0e-8) {
            b0 = r.b0;
            b1 = r.b1;
            // Ignore b0 from regression; treat offset as being the most recently
            // entered value. (If the administrator knows he's put an outlier in,
            // he will rerun the settime operation.) However, the frequency
            // estimate comes from the regression.
            freq = -b1;
            found_freq = true;
        }
    } else {
        agos[0] = 0.0;
        offsets[0] = b0;
    }

    let slew_by = if offset_provided { offset } else { b0 };

    if found_freq {
        log!(
            Info,
            "Making a frequency change of ",
            crate::msg::f(c"%.3f", 1.0e6 * freq),
            " ppm and a slew of ",
            crate::msg::f(c"%.6f", slew_by)
        );
        reference::set_manual_reference(now, slew_by, freq, skew);
    } else {
        log!(Info, "Making a slew of ", crate::msg::f(c"%.6f", slew_by));
        reference::set_manual_reference(now, slew_by, 0.0, skew);
    }

    let new_afreq_ppm = local::read_absolute_frequency();

    // Calculate residuals to store them
    st(|s| {
        for i in 0..s.samples.len() {
            s.samples[i].residual = offsets[i] - (b0 + agos[i] * b1);
        }
    });

    (b0, 1.0e6 * freq, new_afreq_ppm)
}

/// `MNL_AcceptTimestamp()`: the regression's offset, the frequency change and
/// the new absolute frequency.
pub fn accept_timestamp(ts: &Timespec) -> Option<(f64, f64, f64)> {
    if !st(|s| s.enabled) {
        return None;
    }

    let (now, _) = local::read_cooked_time();

    // Make sure the provided timestamp is sane and the sample is not too close
    // to the last one
    if !util::is_time_offset_sane(ts, 0.0) {
        return None;
    }

    if let Some(last) = st(|s| s.samples.last().copied()) {
        let diff = util::diff_timespecs_to_double(&now, &last.when);
        if diff < MIN_SAMPLE_SEPARATION {
            return None;
        }
    }

    let offset = util::diff_timespecs_to_double(&now, ts);

    st(|s| {
        // Check if buffer full up
        if s.samples.len() == MAX_SAMPLES {
            // Shift samples down
            s.samples.remove(0);
        }
        s.samples.push(Sample { when: now, offset, orig_offset: offset, residual: 0.0 });
    });

    Some(estimate_and_set_system(&now, true, offset))
}

/// `slew_samples()`.
fn slew_samples(_raw: &Timespec, cooked: &Timespec, dfreq: f64, doffset: f64, change_type: ChangeType) {
    if change_type == ChangeType::UnknownStep {
        reset();
    }

    st(|s| {
        for sample in &mut s.samples {
            let (when, delta_time) = util::adjust_timespec(&sample.when, cooked, dfreq, doffset);
            sample.when = when;
            sample.offset += delta_time;
        }
    });
}

/// `MNL_Enable()`.
pub fn enable() {
    st(|s| s.enabled = true);
}

/// `MNL_Disable()`.
pub fn disable() {
    st(|s| s.enabled = false);
}

/// `MNL_Reset()`.
pub fn reset() {
    st(|s| s.samples.clear());
}

/// `MNL_IsEnabled()`.
pub fn is_enabled() -> bool {
    st(|s| s.enabled)
}

/// `MNL_ReportSamples()`: at most `max` samples.
pub fn report_samples(max: usize) -> Vec<ManualSamplesReport> {
    st(|s| {
        s.samples
            .iter()
            .take(max)
            .map(|x| ManualSamplesReport {
                when: x.when,
                slewed_offset: x.offset,
                orig_offset: x.orig_offset,
                residual: x.residual,
            })
            .collect()
    })
}

/// `MNL_DeleteSample()`: delete a sample if it's within range, re-estimate the
/// error and drift and apply it to the system clock.
pub fn delete_sample(index: i32) -> bool {
    if !st(|s| index >= 0 && (index as usize) < s.samples.len()) {
        return false;
    }

    // Crunch the samples down onto the one being deleted
    st(|s| s.samples.remove(index as usize));

    // Now re-estimate
    let (now, _) = local::read_cooked_time();
    estimate_and_set_system(&now, false, 0.0);

    true
}
