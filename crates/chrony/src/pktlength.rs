//! `pktlength.c`: how long each command and reply is.

use crate::candm::*;
use std::mem::offset_of;

/// `REQ_LENGTH_ENTRY()`: (command length, padding length).
macro_rules! req {
    ($req:ty, $rpy:ty) => {{
        let command = REQ_HEADER_LENGTH + offset_of!($req, eor);
        let reply = RPY_HEADER_LENGTH + offset_of!($rpy, eor);
        (command as u16, if command < reply { (reply - command) as u16 } else { 0 })
    }};
}

/// `RPY_LENGTH_ENTRY()`.
macro_rules! rpy {
    ($rpy:ty) => {
        (RPY_HEADER_LENGTH + offset_of!($rpy, eor)) as u16
    };
}

const NONE: (u16, u16) = (0, 0);

static REQUEST_LENGTHS: [(u16, u16); N_REQUEST_TYPES as usize] = [
    NONE,                                                     // NULL - not supported
    req!(ReqOnline, RpyNull),                                 // ONLINE
    req!(ReqOffline, RpyNull),                                // OFFLINE
    req!(ReqBurst, RpyNull),                                  // BURST
    req!(ReqModifyMinpoll, RpyNull),                          // MODIFY_MINPOLL
    req!(ReqModifyMaxpoll, RpyNull),                          // MODIFY_MAXPOLL
    req!(ReqDump, RpyNull),                                   // DUMP
    req!(ReqModifyMaxdelay, RpyNull),                         // MODIFY_MAXDELAY
    req!(ReqModifyMaxdelayratio, RpyNull),                    // MODIFY_MAXDELAYRATIO
    req!(ReqModifyMaxupdateskew, RpyNull),                    // MODIFY_MAXUPDATESKEW
    NONE,                                                     // LOGON - not supported
    req!(ReqSettime, RpyManualTimestamp),                     // SETTIME
    NONE,                                                     // LOCAL
    req!(ReqManual, RpyNull),                                 // MANUAL
    req!(ReqNull, RpyNSources),                               // N_SOURCES
    req!(ReqSourceData, RpySourceData),                       // SOURCE_DATA
    req!(ReqNull, RpyNull),                                   // REKEY
    req!(ReqAllowDeny, RpyNull),                              // ALLOW
    req!(ReqAllowDeny, RpyNull),                              // ALLOWALL
    req!(ReqAllowDeny, RpyNull),                              // DENY
    req!(ReqAllowDeny, RpyNull),                              // DENYALL
    req!(ReqAllowDeny, RpyNull),                              // CMDALLOW
    req!(ReqAllowDeny, RpyNull),                              // CMDALLOWALL
    req!(ReqAllowDeny, RpyNull),                              // CMDDENY
    req!(ReqAllowDeny, RpyNull),                              // CMDDENYALL
    req!(ReqAcCheck, RpyNull),                                // ACCHECK
    req!(ReqAcCheck, RpyNull),                                // CMDACCHECK
    NONE,                                                     // ADD_SERVER
    NONE,                                                     // ADD_PEER
    req!(ReqDelSource, RpyNull),                              // DEL_SOURCE
    req!(ReqNull, RpyNull),                                   // WRITERTC
    req!(ReqDfreq, RpyNull),                                  // DFREQ
    NONE,                                                     // DOFFSET - not supported
    req!(ReqNull, RpyTracking),                               // TRACKING
    req!(ReqSourcestats, RpySourcestats),                     // SOURCESTATS
    req!(ReqNull, RpyRtc),                                    // RTCREPORT
    req!(ReqNull, RpyNull),                                   // TRIMRTC
    req!(ReqNull, RpyNull),                                   // CYCLELOGS
    NONE,                                                     // SUBNETS_ACCESSED - not supported
    NONE,                                                     // CLIENT_ACCESSES - not supported
    NONE,                                                     // CLIENT_ACCESSES_BY_INDEX - not supported
    req!(ReqNull, RpyManualList),                             // MANUAL_LIST
    req!(ReqManualDelete, RpyNull),                           // MANUAL_DELETE
    req!(ReqNull, RpyNull),                                   // MAKESTEP
    req!(ReqNull, RpyActivity),                               // ACTIVITY
    req!(ReqModifyMinstratum, RpyNull),                       // MODIFY_MINSTRATUM
    req!(ReqModifyPolltarget, RpyNull),                       // MODIFY_POLLTARGET
    req!(ReqModifyMaxdelaydevratio, RpyNull),                 // MODIFY_MAXDELAYDEVRATIO
    req!(ReqNull, RpyNull),                                   // RESELECT
    req!(ReqReselectDistance, RpyNull),                       // RESELECTDISTANCE
    req!(ReqModifyMakestep, RpyNull),                         // MODIFY_MAKESTEP
    req!(ReqNull, RpySmoothing),                              // SMOOTHING
    req!(ReqSmoothTime, RpyNull),                             // SMOOTHTIME
    req!(ReqNull, RpyNull),                                   // REFRESH
    req!(ReqNull, RpyServerStats),                            // SERVER_STATS
    NONE,                                                     // CLIENT_ACCESSES_BY_INDEX2 - not supported
    NONE,                                                     // LOCAL2 - not supported
    req!(ReqNtpData, RpyNtpData),                             // NTP_DATA
    NONE,                                                     // ADD_SERVER2
    NONE,                                                     // ADD_PEER2
    NONE,                                                     // ADD_SERVER3
    NONE,                                                     // ADD_PEER3
    req!(ReqNull, RpyNull),                                   // SHUTDOWN
    req!(ReqNull, RpyNull),                                   // ONOFFLINE
    NONE,                                                     // ADD_SOURCE
    req!(ReqNtpSourceName, RpyNtpSourceName),                 // NTP_SOURCE_NAME
    req!(ReqNull, RpyNull),                                   // RESET_SOURCES
    req!(ReqAuthData, RpyAuthData),                           // AUTH_DATA
    req!(ReqClientAccessesByIndex, RpyClientAccessesByIndex), // CLIENT_ACCESSES_BY_INDEX3
    req!(ReqSelectData, RpySelectData),                       // SELECT_DATA
    req!(ReqNull, RpyNull),                                   // RELOAD_SOURCES
    req!(ReqDoffset, RpyNull),                                // DOFFSET2
    req!(ReqModifySelectOpts, RpyNull),                       // MODIFY_SELECTOPTS
    req!(ReqModifyOffset, RpyNull),                           // MODIFY_OFFSET
    req!(ReqLocal, RpyNull),                                  // LOCAL3
    req!(ReqNtpSource, RpyNull),                              // ADD_SOURCE2
];

static REPLY_LENGTHS: [u16; N_REPLY_TYPES as usize] = [
    0,                              // empty slot
    rpy!(RpyNull),                  // NULL
    rpy!(RpyNSources),              // N_SOURCES
    rpy!(RpySourceData),            // SOURCE_DATA
    0,                              // MANUAL_TIMESTAMP
    rpy!(RpyTracking),              // TRACKING
    rpy!(RpySourcestats),           // SOURCESTATS
    rpy!(RpyRtc),                   // RTC
    0,                              // SUBNETS_ACCESSED - not supported
    0,                              // CLIENT_ACCESSES - not supported
    0,                              // CLIENT_ACCESSES_BY_INDEX - not supported
    0,                              // MANUAL_LIST - not supported
    rpy!(RpyActivity),              // ACTIVITY
    rpy!(RpySmoothing),             // SMOOTHING
    0,                              // SERVER_STATS - not supported
    0,                              // CLIENT_ACCESSES_BY_INDEX2 - not supported
    0,                              // NTP_DATA - not supported
    rpy!(RpyManualTimestamp),       // MANUAL_TIMESTAMP2
    rpy!(RpyManualList),            // MANUAL_LIST2
    rpy!(RpyNtpSourceName),         // NTP_SOURCE_NAME
    rpy!(RpyAuthData),              // AUTH_DATA
    rpy!(RpyClientAccessesByIndex), // CLIENT_ACCESSES_BY_INDEX3
    0,                              // SERVER_STATS2 - not supported
    rpy!(RpySelectData),            // SELECT_DATA
    0,                              // SERVER_STATS3 - not supported
    rpy!(RpyServerStats),           // SERVER_STATS4
    rpy!(RpyNtpData),               // NTP_DATA2
];

/// `PKL_CommandLength()`.
pub fn command_length(r: &CmdRequest) -> i32 {
    let t = u16::from_be(r.command);
    if t >= N_REQUEST_TYPES {
        return 0;
    }
    let len = REQUEST_LENGTHS[t as usize].0 as i32;
    if len == 0 {
        return 0;
    }
    len + command_padding_length(r)
}

/// `PKL_CommandPaddingLength()`.
pub fn command_padding_length(r: &CmdRequest) -> i32 {
    if r.version < PROTO_VERSION_PADDING {
        return 0;
    }
    let t = u16::from_be(r.command);
    if t >= N_REQUEST_TYPES {
        return 0;
    }
    REQUEST_LENGTHS[t as usize].1 as i32
}

/// `PKL_ReplyLength()`.
pub fn reply_length(r: &CmdReply) -> i32 {
    let t = u16::from_be(r.reply);
    // Note that reply type codes start from 1, not 0
    if !(1..N_REPLY_TYPES).contains(&t) {
        return 0;
    }
    REPLY_LENGTHS[t as usize] as i32
}

/// For the layout test: every command's (length, padding) and every reply's length.
pub fn tables() -> (Vec<(u16, u16)>, Vec<u16>) {
    (REQUEST_LENGTHS.to_vec(), REPLY_LENGTHS.to_vec())
}
