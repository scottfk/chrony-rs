//! `srcparams.h`: the options of an NTP source.

/// `SRC_Connectivity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Connectivity {
    #[default]
    Offline = 0,
    Online = 1,
    MaybeOnline = 2,
}

/// `SourceParameters`.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct SourceParameters {
    pub minpoll: i32,
    pub maxpoll: i32,
    pub connectivity: Connectivity,
    pub auto_offline: i32,
    pub presend_minpoll: i32,
    pub burst: i32,
    pub iburst: i32,
    pub min_stratum: i32,
    pub poll_target: i32,
    pub version: i32,
    pub max_sources: i32,
    pub min_samples: i32,
    pub max_samples: i32,
    pub max_unreach: i32,
    pub filter_length: i32,
    pub interleaved: i32,
    pub sel_options: i32,
    pub nts: i32,
    pub nts_port: i32,
    pub max_nts_retry: i32,
    pub copy: i32,
    pub ext_fields: i32,
    pub authkey: u32,
    pub cert_set: u32,
    pub max_delay: f64,
    pub max_delay_ratio: f64,
    pub max_delay_dev_ratio: f64,
    pub max_delay_quant: f64,
    pub min_delay: f64,
    pub asymmetry: f64,
    pub offset: f64,
}

pub const SRC_DEFAULT_PORT: i32 = 123;
pub const SRC_DEFAULT_MINPOLL: i32 = 6;
pub const SRC_DEFAULT_MAXPOLL: i32 = 10;
pub const SRC_DEFAULT_PRESEND_MINPOLL: i32 = 100;
pub const SRC_DEFAULT_MAXDELAY: f64 = 3.0;
pub const SRC_DEFAULT_MAXDELAYRATIO: f64 = 0.0;
pub const SRC_DEFAULT_MAXDELAYDEVRATIO: f64 = 10.0;
pub const SRC_DEFAULT_MINSTRATUM: i32 = 0;
pub const SRC_DEFAULT_POLLTARGET: i32 = 8;
pub const SRC_DEFAULT_MAXSOURCES: i32 = 4;
pub const SRC_DEFAULT_MINSAMPLES: i32 = -1;
pub const SRC_DEFAULT_MAXSAMPLES: i32 = -1;
pub const SRC_DEFAULT_MAXUNREACH: i32 = 100000;
pub const SRC_DEFAULT_ASYMMETRY: f64 = 1.0;
pub const SRC_DEFAULT_NTSPORT: i32 = 4460;
pub const SRC_DEFAULT_MAXNTSRETRY: i32 = 19;
pub const SRC_DEFAULT_CERTSET: u32 = 0;
pub const INACTIVE_AUTHKEY: u32 = 0;

pub const SRC_SELECT_NOSELECT: i32 = 0x1;
pub const SRC_SELECT_PREFER: i32 = 0x2;
pub const SRC_SELECT_TRUST: i32 = 0x4;
pub const SRC_SELECT_REQUIRE: i32 = 0x8;
