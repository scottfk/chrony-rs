//! `sourcestats.c`: the statistics of a source's samples: the regression of its
//! offsets giving the estimated offset, frequency and skew, the best sample for
//! selection, jitter asymmetry, and the dump files' sample history.

use crate::addressing::IpAddr;
use crate::ntp::NtpSample;
use crate::regress::{self, MIN_SAMPLES_FOR_REGRESS, REGRESS_RUNS_RATIO};
use crate::util::Timespec;
use crate::{cconv, conf, debug_log, local, log, logging, msg, sys, util};
use msg::f;
use std::cell::Cell;

/// The maximum number of samples that we want to store per source.
const MAX_SAMPLES: i32 = 64;

/// The size of the buffers extended for the runs test.
const RUNS_BUF: i32 = MAX_SAMPLES * REGRESS_RUNS_RATIO as i32;

/// The assumed worst case bound on an unknown frequency, 2000ppm, which would be
/// pretty bad.
const WORST_CASE_FREQ_BOUND: f64 = 2000.0 / 1.0e6;

/// The minimum and maximum assumed skew.
const MIN_SKEW: f64 = 1.0e-12;
const MAX_SKEW: f64 = 1.0e+00;

/// The minimum standard deviation.
const MIN_STDDEV: f64 = 1.0e-9;

/// The worst case bound on an unknown standard deviation of the offset.
const WORST_CASE_STDDEV_BOUND: f64 = 4.0;

/// The asymmetry of network jitter when all jitter is in one direction.
const MAX_ASYMMETRY: f64 = 0.5;

/// The minimum estimated asymmetry that can activate the offset correction.
const MIN_ASYMMETRY: f64 = 0.45;

/// The minimum number of consecutive asymmetries with the same sign needed to
/// activate the offset correction.
const MIN_ASYMMETRY_RUN: i32 = 10;

/// The maximum value of the counter.
const MAX_ASYMMETRY_RUN: i32 = 1000;

/// The assumed ratio between the standard deviation of the samples and the peer
/// distance as measured from the round trip time.
const SD_TO_DIST_RATIO: f64 = 0.7;

thread_local! {
    static LOGFILEID: Cell<logging::FileId> = const { Cell::new(-1) };
}

/// `SST_Initialise()`.
pub fn initialise() {
    let id = if conf::with(|c| c.do_log_statistics != 0) {
        logging::file_open(
            b"statistics",
            b"   Date (UTC) Time     IP Address    Std dev'n Est offset  Offset sd  Diff freq   Est skew  Stress  Ns  Bs  Nr  Asym",
        )
    } else {
        -1
    };
    LOGFILEID.with(|l| l.set(id));
}

/// `SST_Finalise()`.
pub fn finalise() {}

/// `RPT_SourcestatsReport` (the fields filled here).
#[derive(Debug, Clone, Copy, Default)]
pub struct SourcestatsReport {
    pub ref_id: u32,
    pub ip_addr: IpAddr,
    pub n_samples: u64,
    pub n_runs: u64,
    pub span_seconds: u64,
    pub resid_freq_ppm: f64,
    pub skew_ppm: f64,
    pub sd: f64,
    pub est_offset: f64,
    pub est_offset_err: f64,
}

/// The part of `RPT_SourceReport` filled by `SST_DoSourceReport()`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SampleReport {
    pub latest_meas_ago: u64,
    pub orig_latest_meas: f64,
    pub latest_meas: f64,
    pub latest_meas_err: f64,
    /// Whether the report's stratum is to be zeroed (no samples).
    pub zero_stratum: bool,
}

/// `SST_GetSelectionData()`'s results.
#[derive(Debug, Clone, Copy)]
pub struct SelectionData {
    pub offset_lo_limit: f64,
    pub offset_hi_limit: f64,
    pub root_distance: f64,
    pub std_dev: f64,
    pub first_sample_ago: f64,
    pub last_sample_ago: f64,
}

/// `SST_GetTrackingData()`'s results.
#[derive(Debug, Clone, Copy)]
pub struct TrackingData {
    pub ref_time: Timespec,
    pub average_offset: f64,
    pub offset_sd: f64,
    pub frequency: f64,
    pub frequency_sd: f64,
    pub skew: f64,
    pub root_delay: f64,
    pub root_dispersion: f64,
}

/// `SST_GetDelayTestData()`'s results.
#[derive(Debug, Clone, Copy)]
pub struct DelayTestData {
    pub last_sample_ago: f64,
    pub predicted_offset: f64,
    pub min_delay: f64,
    pub skew: f64,
    pub std_dev: f64,
}

/// `SST_Stats`: the history of a source's samples.
#[derive(Debug)]
pub struct SourceStats {
    /// Reference ID and IP address (`None` if not an NTP source).
    refid: u32,
    ip_addr: Option<IpAddr>,

    /// User defined minimum and maximum number of samples.
    min_samples: i32,
    max_samples: i32,

    /// User defined minimum delay.
    fixed_min_delay: f64,

    /// User defined asymmetry of network jitter.
    fixed_asymmetry: f64,

    /// Number of samples currently stored, in circular buffers.
    n_samples: i32,

    /// Number of extra samples stored in sample_times, offsets and peer_delays that
    /// are used to extend the runs test.
    runs_samples: i32,

    /// The index of the newest sample.
    last_sample: i32,

    /// Whether the last regression was successful.
    regression_ok: bool,

    /// The best individual sample, in terms of the minimum root distance at the
    /// present time.
    best_single_sample: i32,

    /// The index of the sample with minimum delay in peer_delays.
    min_delay_sample: i32,

    /// The estimated offset (+ve => local fast) at a particular time.
    estimated_offset: f64,
    estimated_offset_sd: f64,
    offset_time: Timespec,

    /// Number of runs of the same sign amongst the residuals.
    nruns: i32,

    /// Number of consecutive estimated asymmetries with the same sign (whose sign
    /// is the asymmetry's).
    asymmetry_run: i32,

    /// The latest estimated asymmetry of network jitter.
    asymmetry: f64,

    /// The estimated frequency: the seconds the local clock gains relative to the
    /// source per unit local time (positive => local clock fast).
    estimated_frequency: f64,
    estimated_frequency_sd: f64,

    /// The assumed worst case bounds on the estimated frequency.
    skew: f64,

    /// The estimated standard deviation of the data points.
    std_dev: f64,

    /// The sample epochs, in terms of the local clock.
    sample_times: [Timespec; RUNS_BUF as usize],

    /// The offsets corresponding to the sample times (positive: the local clock is
    /// FAST of the source, contrary to the NTP code's convention).
    offsets: [f64; RUNS_BUF as usize],

    /// The offsets as originally measured, not slewed with the local clock.
    orig_offsets: [f64; MAX_SAMPLES as usize],

    /// The peer delays: the round trip measurement delays to the peer.
    peer_delays: [f64; RUNS_BUF as usize],

    /// The peer dispersions: the skew and local precision dispersion terms.
    peer_dispersions: [f64; MAX_SAMPLES as usize],

    /// The root delays of each sample.
    root_delays: [f64; MAX_SAMPLES as usize],

    /// The root dispersions of each sample at the time of the measurements.
    root_dispersions: [f64; MAX_SAMPLES as usize],
}

/// `estimate_asymmetry()`: the asymmetry of network jitter, as the slope of offset
/// against network delay in a multiple linear regression, if it's significant and
/// its sign doesn't change frequently.
fn estimate_asymmetry(
    times_back: &[f64],
    offsets: &[f64],
    delays: &[f64],
    n: usize,
    asymmetry: &mut f64,
    asymmetry_run: &mut i32,
) -> bool {
    // Reset the counter when the regression fails or the sign changes
    let a = match regress::multiple_regress(times_back, delays, offsets, n) {
        Some(a) if !(a * *asymmetry_run as f64).lt(&0.0) => a,
        _ => {
            *asymmetry = 0.0;
            *asymmetry_run = 0;
            return false;
        }
    };

    if a <= -MIN_ASYMMETRY && *asymmetry_run > -MAX_ASYMMETRY_RUN {
        *asymmetry_run -= 1;
    } else if a >= MIN_ASYMMETRY && *asymmetry_run < MAX_ASYMMETRY_RUN {
        *asymmetry_run += 1;
    }

    if asymmetry_run.abs() < MIN_ASYMMETRY_RUN {
        return false;
    }

    *asymmetry = cconv::clamp(-MAX_ASYMMETRY, a, MAX_ASYMMETRY);

    true
}

/// The next whitespace-separated numbers of a dump file's line, as `sscanf()` with
/// a format of `%d` or `%lf` conversions converts them: `None` unless all convert.
fn scan_ints<const N: usize>(line: &[u8]) -> Option<[i32; N]> {
    let mut v = [0; N];
    let mut pos = 0;
    for x in &mut v {
        let (n, used) = sys::scan_int_n(&line[pos..])?;
        *x = n;
        pos += used;
    }
    Some(v)
}

fn scan_doubles<const N: usize>(line: &[u8]) -> Option<[f64; N]> {
    let mut v = [0.0; N];
    let mut pos = 0;
    for x in &mut v {
        let (d, used) = sys::scan_double_n(&line[pos..])?;
        *x = d;
        pos += used;
    }
    Some(v)
}

impl SourceStats {
    /// `SST_CreateInstance()`.
    pub fn new(
        refid: u32,
        addr: Option<IpAddr>,
        min_samples: i32,
        max_samples: i32,
        min_delay: f64,
        asymmetry: f64,
    ) -> SourceStats {
        let max_samples = if max_samples > 0 { max_samples.clamp(1, MAX_SAMPLES) } else { MAX_SAMPLES };
        let mut inst = SourceStats {
            refid,
            ip_addr: addr,
            min_samples: min_samples.clamp(1, max_samples),
            max_samples,
            fixed_min_delay: min_delay,
            fixed_asymmetry: asymmetry,
            n_samples: 0,
            runs_samples: 0,
            last_sample: 0,
            regression_ok: false,
            best_single_sample: 0,
            min_delay_sample: 0,
            estimated_offset: 0.0,
            estimated_offset_sd: 0.0,
            offset_time: Timespec::default(),
            nruns: 0,
            asymmetry_run: 0,
            asymmetry: 0.0,
            estimated_frequency: 0.0,
            estimated_frequency_sd: 0.0,
            skew: 0.0,
            std_dev: 0.0,
            sample_times: [Timespec::default(); RUNS_BUF as usize],
            offsets: [0.0; RUNS_BUF as usize],
            orig_offsets: [0.0; MAX_SAMPLES as usize],
            peer_delays: [0.0; RUNS_BUF as usize],
            peer_dispersions: [0.0; MAX_SAMPLES as usize],
            root_delays: [0.0; MAX_SAMPLES as usize],
            root_dispersions: [0.0; MAX_SAMPLES as usize],
        };
        inst.reset();
        inst
    }

    /// `SST_ResetInstance()`.
    pub fn reset(&mut self) {
        self.n_samples = 0;
        self.runs_samples = 0;
        self.last_sample = 0;
        self.regression_ok = false;
        self.best_single_sample = 0;
        self.min_delay_sample = 0;
        self.estimated_frequency = 0.0;
        self.estimated_frequency_sd = WORST_CASE_FREQ_BOUND;
        self.skew = WORST_CASE_FREQ_BOUND;
        self.estimated_offset = 0.0;
        self.estimated_offset_sd = WORST_CASE_STDDEV_BOUND;
        self.offset_time = Timespec::default();
        self.std_dev = WORST_CASE_STDDEV_BOUND;
        self.nruns = 0;
        self.asymmetry_run = 0;
        self.asymmetry = 0.0;
    }

    /// `SST_SetRefid()`.
    pub fn set_refid(&mut self, refid: u32, addr: Option<IpAddr>) {
        self.refid = refid;
        self.ip_addr = addr;
    }

    /// The source's name in messages: its address or reference ID.
    fn name(&self) -> Vec<u8> {
        match &self.ip_addr {
            Some(ip) => util::ip_to_string(ip),
            None => util::refid_to_string(self.refid),
        }
    }

    /// `prune_register()`: drop the oldest samples from the regression.
    fn prune_register(&mut self, new_oldest: i32) {
        if new_oldest == 0 {
            return;
        }

        assert!(self.n_samples >= new_oldest);
        self.n_samples -= new_oldest;
        self.runs_samples += new_oldest;
        if self.runs_samples > self.n_samples * (REGRESS_RUNS_RATIO as i32 - 1) {
            self.runs_samples = self.n_samples * (REGRESS_RUNS_RATIO as i32 - 1);
        }

        assert!(self.n_samples + self.runs_samples <= RUNS_BUF);

        self.find_min_delay_sample();
    }

    /// `SST_AccumulateSample()`.
    pub fn accumulate_sample(&mut self, sample: &NtpSample) {
        // Make room for the new sample
        if self.n_samples > 0 && (self.n_samples == MAX_SAMPLES || self.n_samples == self.max_samples) {
            self.prune_register(1);
        }

        // Make sure it's newer than the last sample
        if self.n_samples != 0
            && util::compare_timespecs(&self.sample_times[self.last_sample as usize], &sample.time) >= 0
        {
            log!(Warn, "Out of order sample detected, discarding history for ", self.name());
            self.reset();
        }

        self.last_sample = (self.last_sample + 1) % RUNS_BUF;
        let n = self.last_sample as usize;
        let m = n % MAX_SAMPLES as usize;

        // The sense of the offset is flipped here
        self.sample_times[n] = sample.time;
        self.offsets[n] = -sample.offset;
        self.orig_offsets[m] = -sample.offset;
        self.peer_delays[n] = sample.peer_delay;
        self.peer_dispersions[m] = sample.peer_dispersion;
        self.root_delays[m] = sample.root_delay;
        self.root_dispersions[m] = sample.root_dispersion;

        if self.peer_delays[n] < self.fixed_min_delay {
            self.peer_delays[n] = 2.0 * self.fixed_min_delay - self.peer_delays[n];
        }

        if self.n_samples == 0 || self.peer_delays[n] < self.peer_delays[self.min_delay_sample as usize] {
            self.min_delay_sample = n as i32;
        }

        self.n_samples += 1;
    }

    /// `get_runsbuf_index()`: the index of the i-th sample in sample_times, offsets
    /// and peer_delays; i can be negative down to -runs_samples.
    fn runsbuf_index(&self, i: i32) -> usize {
        ((self.last_sample + 2 * RUNS_BUF - self.n_samples + i + 1) as u32 % RUNS_BUF as u32) as usize
    }

    /// `get_buf_index()`: the index of the i-th sample in the other buffers.
    fn buf_index(&self, i: i32) -> usize {
        ((self.last_sample + RUNS_BUF - self.n_samples + i + 1) as u32 % MAX_SAMPLES as u32) as usize
    }

    /// `convert_to_intervals()`: the intervals between each sample (from
    /// -runs_samples) and the most recent one, at `times_back[0..]`.
    fn convert_to_intervals(&self, times_back: &mut [f64]) {
        let ts = self.sample_times[self.last_sample as usize];
        for i in -self.runs_samples..self.n_samples {
            // The entries should end up negative
            times_back[(i + self.runs_samples) as usize] =
                util::diff_timespecs_to_double(&self.sample_times[self.runsbuf_index(i)], &ts);
        }
    }

    /// `find_best_sample_index()`: with the computed skew, the sample offering the
    /// tightest bound on root distance (`times_back[i]` is the i-th sample's).
    fn find_best_sample_index(&mut self, times_back: &[f64]) {
        if self.n_samples == 0 {
            return;
        }

        let mut best_index = -1;
        let mut best_root_distance = f64::MAX;

        for i in 0..self.n_samples {
            let j = self.buf_index(i);

            let elapsed = -times_back[i as usize];
            assert!(elapsed >= 0.0);

            let root_distance = self.root_dispersions[j] + elapsed * self.skew + 0.5 * self.root_delays[j];
            if root_distance < best_root_distance {
                best_root_distance = root_distance;
                best_index = i;
            }
        }

        assert!(best_index >= 0);
        self.best_single_sample = best_index;
    }

    /// `find_min_delay_sample()`.
    fn find_min_delay_sample(&mut self) {
        self.min_delay_sample = self.runsbuf_index(-self.runs_samples) as i32;

        for i in -self.runs_samples + 1..self.n_samples {
            let index = self.runsbuf_index(i);
            if self.peer_delays[index] < self.peer_delays[self.min_delay_sample as usize] {
                self.min_delay_sample = index as i32;
            }
        }
    }

    /// `correct_asymmetry()`: correct the offsets (from -runs_samples) for the fixed
    /// or estimated asymmetry of the jitter.
    fn correct_asymmetry(&mut self, times_back: &[f64], offsets: &mut [f64]) {
        // Check if the asymmetry was not specified to be zero
        if self.fixed_asymmetry == 0.0 {
            return;
        }

        let min_delay = self.min_round_trip_delay();
        let n = (self.runs_samples + self.n_samples) as usize;
        let mut delays = [0.0f64; RUNS_BUF as usize];

        for (i, d) in delays.iter_mut().enumerate().take(n) {
            *d = self.peer_delays[self.runsbuf_index(i as i32 - self.runs_samples)] - min_delay;
        }

        if self.fixed_asymmetry.abs() <= MAX_ASYMMETRY {
            self.asymmetry = self.fixed_asymmetry;
        } else {
            let (mut asymmetry, mut run) = (self.asymmetry, self.asymmetry_run);
            let ok = estimate_asymmetry(times_back, offsets, &delays, n, &mut asymmetry, &mut run);
            self.asymmetry = asymmetry;
            self.asymmetry_run = run;
            if !ok {
                return;
            }
        }

        // Correct the offsets
        for i in 0..n {
            offsets[i] -= self.asymmetry * delays[i];
        }
    }

    /// `SST_DoNewRegression()`: find the set of most recent samples that give the
    /// tightest confidence interval for the frequency, and truncate the register
    /// down to that number of samples.
    pub fn do_new_regression(&mut self) {
        // The C arrays' index 0 is at runs_samples in times_back and offsets
        let mut times_back = [0.0f64; RUNS_BUF as usize];
        let mut offsets = [0.0f64; RUNS_BUF as usize];
        let mut peer_distances = [0.0f64; MAX_SAMPLES as usize];
        let mut weights = [0.0f64; RUNS_BUF as usize];
        let runs = self.runs_samples as usize;
        let n = self.n_samples as usize;

        self.convert_to_intervals(&mut times_back);

        if self.n_samples > 0 {
            for i in -self.runs_samples..self.n_samples {
                offsets[(i + self.runs_samples) as usize] = self.offsets[self.runsbuf_index(i)];
            }

            let mut min_distance = f64::MAX;
            for i in 0..self.n_samples {
                let j = self.buf_index(i);
                peer_distances[i as usize] = 0.5 * self.peer_delays[self.runsbuf_index(i)] + self.peer_dispersions[j];
                if peer_distances[i as usize] < min_distance {
                    min_distance = peer_distances[i as usize];
                }
            }

            // And now, work out the weight vector

            let precision = local::get_sys_precision_as_quantum();
            let median_distance = regress::find_median_of(&peer_distances[..n]);

            let mut sd = (median_distance - min_distance) / SD_TO_DIST_RATIO;
            sd = cconv::clamp(precision, sd, min_distance);
            min_distance += precision;

            for i in 0..n {
                let mut sd_weight = 1.0;
                if peer_distances[i] > min_distance {
                    sd_weight += (peer_distances[i] - min_distance) / sd;
                }
                // The regression takes the weights at the same offset as the points
                weights[runs + i] = sd_weight * sd_weight;
            }

            self.correct_asymmetry(&times_back, &mut offsets);
        }

        let result = regress::find_best_regression(&times_back, &offsets, &weights, n, runs, self.min_samples as usize);
        self.regression_ok = result.is_some();

        let times_back_start;
        if let Some(r) = result {
            let old_skew = self.skew;
            let old_freq = self.estimated_frequency;

            self.estimated_frequency = r.regression.b1;
            self.estimated_frequency_sd = cconv::clamp(MIN_SKEW, r.regression.sb1, MAX_SKEW);
            self.skew = r.regression.sb1 * regress::get_t_coef(r.dof);
            self.estimated_offset = r.regression.b0;
            self.offset_time = self.sample_times[self.last_sample as usize];
            self.estimated_offset_sd = r.regression.sb0;
            self.std_dev = cconv::max(MIN_STDDEV, r.regression.s2.sqrt());
            self.nruns = r.n_runs;

            self.skew = cconv::clamp(MIN_SKEW, self.skew, MAX_SKEW);
            let stress = (old_freq - self.estimated_frequency).abs() / old_skew;
            let best_start = r.new_start as i32;

            debug_log!(
                "off=",
                f(c"%e", self.estimated_offset),
                " freq=",
                f(c"%e", self.estimated_frequency),
                " skew=",
                f(c"%e", self.skew),
                " n=",
                self.n_samples,
                " bs=",
                best_start,
                " runs=",
                self.nruns,
                " asym=",
                f(c"%f", self.asymmetry),
                " arun=",
                self.asymmetry_run
            );

            let logfileid = LOGFILEID.with(|l| l.get());
            if logfileid != -1 {
                logging::file_write(
                    logfileid,
                    &msg!(
                        util::time_to_log_form(self.offset_time.tv_sec),
                        " ",
                        msg::pad(&self.name(), -15),
                        " ",
                        f(c"%10.3e", self.std_dev),
                        " ",
                        f(c"%10.3e", self.estimated_offset),
                        " ",
                        f(c"%10.3e", self.estimated_offset_sd),
                        " ",
                        f(c"%10.3e", self.estimated_frequency),
                        " ",
                        f(c"%10.3e", self.skew),
                        " ",
                        f(c"%7.1e", stress),
                        " ",
                        msg::d(self.n_samples as i64, 3),
                        " ",
                        msg::d(best_start as i64, 3),
                        " ",
                        msg::d(self.nruns as i64, 3),
                        " ",
                        f(c"%5.2f", self.asymmetry)
                    ),
                );
            }

            times_back_start = runs + best_start as usize;
            self.prune_register(best_start);
        } else {
            self.estimated_frequency_sd = WORST_CASE_FREQ_BOUND;
            self.skew = WORST_CASE_FREQ_BOUND;
            self.estimated_offset_sd = WORST_CASE_STDDEV_BOUND;
            self.std_dev = WORST_CASE_STDDEV_BOUND;
            self.nruns = 0;

            if self.n_samples > 0 {
                self.estimated_offset = self.offsets[self.last_sample as usize];
                self.offset_time = self.sample_times[self.last_sample as usize];
            } else {
                self.estimated_offset = 0.0;
                self.offset_time = Timespec::default();
            }

            // QUIRK: the intervals are taken from the start of the array, which with
            // extra runs samples (after pruning with maxsamples below 3) are those of
            // older samples (see QUIRKS.md)
            times_back_start = 0;
        }

        self.find_best_sample_index(&times_back[times_back_start..]);
    }

    /// `SST_GetFrequencyRange()`: the assumed worst case range of the source's
    /// frequency.
    pub fn get_frequency_range(&self) -> (f64, f64) {
        let freq = self.estimated_frequency;
        let skew = self.skew;

        // Used only for delta and epsilon in ntp_core: limit the skew to a reasonable
        // maximum to avoid failing the dispersion test too easily
        if skew > WORST_CASE_FREQ_BOUND {
            return (-WORST_CASE_FREQ_BOUND, WORST_CASE_FREQ_BOUND);
        }
        (freq - skew, freq + skew)
    }

    /// `SST_GetSelectionData()`: the data (`None` without samples, when C writes
    /// nothing) and whether the source is selectable, as C writes the data before
    /// checking the regression.
    pub fn get_selection_data(&self, now: &Timespec) -> Option<(SelectionData, bool)> {
        if self.n_samples == 0 {
            return None;
        }

        let i = self.runsbuf_index(self.best_single_sample);
        let j = self.buf_index(self.best_single_sample);

        let sample_elapsed = util::diff_timespecs_to_double(now, &self.sample_times[i]).abs();
        let offset = self.offsets[i] + sample_elapsed * self.estimated_frequency;
        let root_distance = 0.5 * self.root_delays[j] + self.root_dispersions[j] + sample_elapsed * self.skew;

        let mut data = SelectionData {
            offset_lo_limit: offset - root_distance,
            offset_hi_limit: offset + root_distance,
            root_distance,
            std_dev: self.std_dev,
            first_sample_ago: util::diff_timespecs_to_double(now, &self.sample_times[self.runsbuf_index(0)]),
            last_sample_ago: util::diff_timespecs_to_double(
                now,
                &self.sample_times[self.runsbuf_index(self.n_samples - 1)],
            ),
        };

        // If maxsamples is too small to have a successful regression, enable the
        // selection as a special case for a fast update/print-once reference mode
        if !self.regression_ok && self.n_samples < MIN_SAMPLES_FOR_REGRESS as i32 && self.n_samples == self.max_samples
        {
            data.std_dev = conf::with(|c| c.max_jitter);
        } else if !self.regression_ok {
            return Some((data, false));
        }

        debug_log!(
            "n=",
            self.n_samples,
            " off=",
            f(c"%f", offset),
            " dist=",
            f(c"%f", root_distance),
            " sd=",
            f(c"%f", data.std_dev),
            " first_ago=",
            f(c"%f", data.first_sample_ago),
            " last_ago=",
            f(c"%f", data.last_sample_ago)
        );

        Some((data, true))
    }

    /// `SST_GetTrackingData()`.
    pub fn get_tracking_data(&self) -> TrackingData {
        assert!(self.n_samples > 0);

        let i = self.runsbuf_index(self.best_single_sample);
        let j = self.buf_index(self.best_single_sample);

        let offset_sd = self.estimated_offset_sd;
        let elapsed_sample = util::diff_timespecs_to_double(&self.offset_time, &self.sample_times[i]);
        let d = TrackingData {
            ref_time: self.offset_time,
            average_offset: self.estimated_offset,
            offset_sd,
            frequency: self.estimated_frequency,
            frequency_sd: self.estimated_frequency_sd,
            skew: self.skew,
            root_delay: self.root_delays[j],
            root_dispersion: self.root_dispersions[j] + self.skew * elapsed_sample + offset_sd,
        };

        debug_log!(
            "n=",
            self.n_samples,
            " off=",
            f(c"%f", d.average_offset),
            " offsd=",
            f(c"%f", d.offset_sd),
            " freq=",
            f(c"%e", d.frequency),
            " freqsd=",
            f(c"%e", d.frequency_sd),
            " skew=",
            f(c"%e", d.skew),
            " delay=",
            f(c"%f", d.root_delay),
            " disp=",
            f(c"%f", d.root_dispersion)
        );

        d
    }

    /// `SST_SlewSamples()`.
    pub fn slew_samples(&mut self, when: &Timespec, dfreq: f64, doffset: f64) {
        if self.n_samples == 0 {
            return;
        }

        for m in -self.runs_samples..self.n_samples {
            let i = self.runsbuf_index(m);
            let (t, delta_time) = util::adjust_timespec(&self.sample_times[i], when, dfreq, doffset);
            self.sample_times[i] = t;
            self.offsets[i] += delta_time;
        }

        // Update the regression estimates
        let prev = self.offset_time;
        let prev_offset = self.estimated_offset;
        let prev_freq = self.estimated_frequency;
        let (t, delta_time) = util::adjust_timespec(&self.offset_time, when, dfreq, doffset);
        self.offset_time = t;
        self.estimated_offset += delta_time;
        self.estimated_frequency = (self.estimated_frequency - dfreq) / (1.0 - dfreq);

        debug_log!(
            "n=",
            self.n_samples,
            " m=",
            self.runs_samples,
            " old_off_time=",
            util::timespec_to_string(&prev),
            " new=",
            util::timespec_to_string(&self.offset_time),
            " old_off=",
            f(c"%f", prev_offset),
            " new_off=",
            f(c"%f", self.estimated_offset),
            " old_freq=",
            f(c"%.3f", 1.0e6 * prev_freq),
            " new_freq=",
            f(c"%.3f", 1.0e6 * self.estimated_frequency)
        );
    }

    /// `SST_CorrectOffset()`.
    pub fn correct_offset(&mut self, doffset: f64) {
        if self.n_samples == 0 {
            return;
        }

        for i in -self.runs_samples..self.n_samples {
            let k = self.runsbuf_index(i);
            self.offsets[k] += doffset;
        }

        self.estimated_offset += doffset;
    }

    /// `SST_AddDispersion()`.
    pub fn add_dispersion(&mut self, dispersion: f64) {
        for m in 0..self.n_samples {
            let i = self.buf_index(m);
            self.root_dispersions[i] += dispersion;
            self.peer_dispersions[i] += dispersion;
        }
    }

    /// `SST_PredictOffset()`.
    pub fn predict_offset(&self, when: &Timespec) -> f64 {
        if self.n_samples < MIN_SAMPLES_FOR_REGRESS as i32 {
            // No useful statistics: use the latest sample or zero without samples
            if self.n_samples > 0 { self.offsets[self.last_sample as usize] } else { 0.0 }
        } else {
            let elapsed = util::diff_timespecs_to_double(when, &self.offset_time);
            self.estimated_offset + elapsed * self.estimated_frequency
        }
    }

    /// `SST_MinRoundTripDelay()`.
    pub fn min_round_trip_delay(&self) -> f64 {
        if self.fixed_min_delay > 0.0 {
            return self.fixed_min_delay;
        }

        if self.n_samples == 0 {
            return f64::MAX;
        }

        self.peer_delays[self.min_delay_sample as usize]
    }

    /// `SST_GetDelayTestData()`.
    pub fn get_delay_test_data(&self, sample_time: &Timespec) -> Option<DelayTestData> {
        if self.n_samples < 6 {
            return None;
        }

        let last_sample_ago = util::diff_timespecs_to_double(sample_time, &self.offset_time);
        Some(DelayTestData {
            last_sample_ago,
            predicted_offset: self.estimated_offset + last_sample_ago * self.estimated_frequency,
            min_delay: self.min_round_trip_delay(),
            skew: self.skew,
            std_dev: self.std_dev,
        })
    }

    /// `SST_SaveToFile()`: whether there were samples to save.
    pub fn save_to_file(&self, out: sys::File) -> bool {
        if self.n_samples < 1 {
            return false;
        }

        out.write(&msg!(self.n_samples, " ", self.asymmetry_run, "\n"));

        for m in 0..self.n_samples {
            let i = self.runsbuf_index(m);
            let j = self.buf_index(m);

            out.write(&msg!(
                util::timespec_to_string(&self.sample_times[i]),
                " ",
                f(c"%.6e", self.offsets[i]),
                " ",
                f(c"%.6e", self.orig_offsets[j]),
                " ",
                f(c"%.6e", self.peer_delays[i]),
                " ",
                f(c"%.6e", self.peer_dispersions[j]),
                " ",
                f(c"%.6e", self.root_delays[j]),
                " ",
                f(c"%.6e", self.root_dispersions[j]),
                "\n"
            ));
        }

        true
    }

    /// `SST_LoadFromFile()`: whether the samples were loaded.
    pub fn load_from_file(&mut self, input: sys::File) -> bool {
        let Some([n_samples, arun]) = input.gets(256).and_then(|l| scan_ints::<2>(&l)) else {
            return false;
        };
        if !(1..=MAX_SAMPLES).contains(&n_samples) {
            return false;
        }

        self.reset();

        let (now, _) = local::read_cooked_time();

        for i in 0..n_samples as usize {
            let Some(v) = input.gets(256).and_then(|l| scan_doubles::<7>(&l)) else {
                return false;
            };
            let sample_time = v[0];
            self.offsets[i] = v[1];
            self.orig_offsets[i] = v[2];
            self.peer_delays[i] = v[3];
            self.peer_dispersions[i] = v[4];
            self.root_delays[i] = v[5];
            self.root_dispersions[i] = v[6];

            if !util::is_time_offset_sane(&now, sample_time - util::timespec_to_double(&now)) {
                return false;
            }

            // Some resolution is lost in the double format, but that's ok
            self.sample_times[i] = util::double_to_timespec(sample_time);

            // Make sure the samples are sane and they are in order
            if !util::is_time_offset_sane(&self.sample_times[i], -self.offsets[i])
                || util::compare_timespecs(&now, &self.sample_times[i]) < 0
                || !(self.peer_delays[i].abs() < 1.0e6
                    && self.peer_dispersions[i].abs() < 1.0e6
                    && self.root_delays[i].abs() < 1.0e6
                    && self.root_dispersions[i].abs() < 1.0e6)
                || (i > 0 && util::compare_timespecs(&self.sample_times[i], &self.sample_times[i - 1]) <= 0)
            {
                return false;
            }
        }

        self.n_samples = n_samples;
        self.last_sample = self.n_samples - 1;
        self.asymmetry_run = arun.clamp(-MAX_ASYMMETRY_RUN, MAX_ASYMMETRY_RUN);

        self.find_min_delay_sample();
        self.do_new_regression();

        true
    }

    /// `SST_DoSourceReport()`.
    pub fn do_source_report(&self, now: &Timespec) -> SampleReport {
        if self.n_samples > 0 {
            let i = self.runsbuf_index(self.n_samples - 1);
            let j = self.buf_index(self.n_samples - 1);

            // Align the sample time to reduce the leak of the NTP receive timestamp
            let mut last_sample_time = self.sample_times[i];
            if self.ip_addr.is_some() {
                last_sample_time.tv_nsec = 0;
            }
            SampleReport {
                orig_latest_meas: self.orig_offsets[j],
                latest_meas: self.offsets[i],
                latest_meas_err: 0.5 * self.root_delays[j] + self.root_dispersions[j],
                latest_meas_ago: cconv::f64_to_u64(util::diff_timespecs_to_double(now, &last_sample_time)),
                zero_stratum: false,
            }
        } else {
            SampleReport {
                latest_meas_ago: u32::MAX as u64,
                orig_latest_meas: 0.0,
                latest_meas: 0.0,
                latest_meas_err: 0.0,
                zero_stratum: true,
            }
        }
    }

    /// `SST_Samples()`.
    pub fn samples(&self) -> i32 {
        self.n_samples
    }

    /// `SST_GetMinSamples()`.
    pub fn get_min_samples(&self) -> i32 {
        self.min_samples
    }

    /// `SST_DoSourcestatsReport()`.
    pub fn do_sourcestats_report(&self, report: &mut SourcestatsReport, now: &Timespec) {
        report.n_samples = self.n_samples as u64;
        report.n_runs = self.nruns as u64;

        if self.n_samples > 0 {
            let bi = self.runsbuf_index(self.best_single_sample);
            let bj = self.buf_index(self.best_single_sample);

            let dspan = util::diff_timespecs_to_double(
                &self.sample_times[self.last_sample as usize],
                &self.sample_times[self.runsbuf_index(0)],
            );
            let elapsed = util::diff_timespecs_to_double(now, &self.offset_time);
            let sample_elapsed = util::diff_timespecs_to_double(now, &self.sample_times[bi]);

            report.span_seconds = cconv::f64_to_u64(dspan.round());
            report.est_offset = self.estimated_offset + elapsed * self.estimated_frequency;
            report.est_offset_err = self.estimated_offset_sd
                + sample_elapsed * self.skew
                + (0.5 * self.root_delays[bj] + self.root_dispersions[bj]);
        } else {
            report.span_seconds = 0;
            report.est_offset = 0.0;
            report.est_offset_err = 0.0;
        }

        report.resid_freq_ppm = 1.0e6 * self.estimated_frequency;
        report.skew_ppm = 1.0e6 * self.skew;
        report.sd = self.std_dev;
    }

    /// `SST_GetJitterAsymmetry()`.
    pub fn get_jitter_asymmetry(&self) -> f64 {
        self.asymmetry
    }
}
