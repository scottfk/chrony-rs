//! `tempcomp.c`: temperature compensation, ported in a later phase. Without a
//! `tempcomp` directive it does nothing.

use crate::{conf, log_fatal};

/// `TMC_Initialise()`.
pub fn initialise() {
    if conf::with(|c| c.tempcomp_sensor_file.is_some()) {
        log_fatal!("Temperature compensation not supported yet");
    }
}

/// `TMC_Finalise()`.
pub fn finalise() {}
