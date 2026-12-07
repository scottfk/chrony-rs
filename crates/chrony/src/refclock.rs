//! `refclock.c`: reference clocks, ported in phase 4. Until then any `refclock`
//! directive is fatal (in `cmdmon::DaemonConsumers`), and without refclocks these
//! functions do what C's do.

use crate::{cmdmon, conf};

/// `RCL_Initialise()`.
pub fn initialise() {
    conf::add_refclocks(&mut cmdmon::DaemonConsumers);
}

/// `RCL_Finalise()`.
pub fn finalise() {}

/// `RCL_StartRefclocks()`.
pub fn start_refclocks() {}
