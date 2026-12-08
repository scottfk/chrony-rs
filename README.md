# chrony-rs

A drop-in port/reimplementation, in Rust, of [chrony](https://chrony-project.org/)'s NTP
daemon `chronyd` and its control program `chronyc`. Currently just something fun for me
to tinker with in Claude, and the follow-on to [fuse-rs](https://github.com/scottfk/fuse-rs),
[shadow-rs](https://github.com/scottfk/shadow-rs) and the ports before them.

`chronyd` runs as root at boot, then drops to the `ntp` user while keeping the
capabilities it needs to set the clock and bind port 123. It parses packets from the
internet (NTP replies from pool servers, NTS-KE over TLS, and, when serving, requests
from anyone), and its numbers steer the system clock. That makes it the largest piece of
network-facing C on hydra after the kernel, and the reason for this port.

## Goals

- **Drop-in compatible with chrony 4.9** (Gentoo's `net-misc/chrony`), as built for
  hydra: the same command lines, `chrony.conf` directives and error messages, keys file,
  drift, RTC and log file formats, the same NTP and NTS packets on the wire, the same
  cmdmon protocol (so C `chronyc` works with Rust `chronyd` and the other way around),
  the same `chronyc` output, the same syslog text and exit statuses, and the same clock
  steering through `adjtimex`. Upstream quirks are reproduced on purpose and listed in
  QUIRKS.md. Improvements come later, as deliberate changes.
- **The same arithmetic as the C source.** Floating point is ported operation for
  operation, so given the same inputs chrony-rs computes bit-identical offsets,
  frequencies and statistics (see [Floating point](#floating-point)).
- **Linux only.**
- **Small and boring:** `libc` as the only outside crate dependency, no async (chronyd's
  own `sched.c` select loop is ported as it is), and `unsafe` confined to `sys` modules.
  The C libraries chrony already links stay, through FFI: GnuTLS (NTS-KE), Nettle
  (AES-SIV-CMAC, AES-GCM-SIV and the `sechash` key hashes), libcap, libseccomp, and
  libedit for `chronyc`.

## Status

All eight phases are done, and the port is packaged for Gentoo (2026-12-07). Phase 1 (groundwork, 2026-12-06) ported the configuration
parser, the keys file, logging and the support modules, with `chronyd -p` (print the
configuration). Phase 2 (`chronyc`, 2026-12-06) is complete, every command and report,
checked against C's `chronyc` through a scripted stand-in for the daemon's command
socket. Phase 3 (a stratum-1 server, 2026-12-07): `chronyd` runs as a server without
sources, the way chrony's simulation scenarios run theirs. In all 62 scenarios with such
a server, Rust's gives the C clients the same packets, logs and `chronyc` output as C's,
and so it does to a scripted node's hostile packets, MACs, extension fields and remote
commands. Phase 4 (sources and the client side, 2026-12-07): `chronyd` polls servers
and peers, resolves names, manages pools, filters, selects and combines sources, and
answers `chronyc`'s source requests. Every simulation scenario runs each node with
Rust's `chronyd` unless its configuration needs a later phase, and all 68 upstream
scenarios that run in hydra's build, and the scripted ones, come out the same as with
C's. Phase 5 (the clock, 2026-12-07) added the RTC driver (`rtcfile`, `-s`, trimming)
and temperature compensation, so 927 of 961 node runs are now Rust's. Phase 6
(reference clocks, 2026-12-07) added the SHM, SOCK, PHC and RTC refclocks, and with
them every node of every scenario that runs in hydra's build is Rust's (967 node
runs), all the same as C's. Phase 7 (NTS, privileges and hostile input, 2026-12-07)
added NTS (NTS-KE over GnuTLS, cookies, AES-SIV and the NTS extension fields, client and
server, with the NTS-KE helper processes), privops and the seccomp filter: with it every
upstream scenario runs, `139-nts` included, and comes out the same as C's, and a Rust
server or client works with a C one over a real network, under every filter level.
Phase 8 (packaging, 2026-12-07):
[`contrib/gentoo/net-misc/chrony/chrony-4.9_p9999.ebuild`](contrib/gentoo/net-misc/chrony/chrony-4.9_p9999.ebuild)
builds net-misc/chrony-4.9 as Gentoo does (man pages, configuration, OpenRC and systemd
services, tmpfiles and logrotate files) and installs chrony-rs's `chronyd` and `chronyc`
over C's. It pins hydra's USE flags, which are Gentoo's defaults. It was rehearsed on the test VM: C 4.9, then
chrony-rs, then back to C from a `quickpkg` binary package, all with hydra's
configuration (four pool servers, `rtcsync`, `-u ntp -F 2` through the init script).
Since 2026-12-08, hydra runs it: `=net-misc/chrony-4.9_p9999 **` in
`package.accept_keywords` and Gentoo's builds kept out with a `package.mask` of
`net-misc/chrony::gentoo`. The Rust `chronyd` runs from the default runlevel as
`-u ntp -F 2` with the seccomp filter loaded, and it synchronizes to the pool (stratum 2,
about 0.1 ms from NTP time). The ebuild's header says how to go back to C. The
plan and its status live in the [roadmap](#roadmap)
below, which is updated as each step lands.

The reference is the `chrony-4.9` release tarball with the ebuild's `src_prepare`: two
Gentoo patches (pool vendor zone, systemd unit) and the `/etc/chrony/chrony.conf` path
sed. It's built as `net-misc/chrony-4.9` builds it for hydra's USE="caps cmdmon nettle
nts phc readline refclock rtc seccomp sechash -debug -libtomcrypt -nss -pps -samba"
([tools/build-reference.sh](tools/build-reference.sh)), with hydra's CFLAGS plus
`-ffp-contract=off`. Without that flag the build's code is the same size as the installed
`chronyd` and `chronyc`, with exactly the same libraries and imported symbols.

### Floating point

Hydra's CFLAGS include `-march=native`, so GCC turns many `a*b+c` expressions into fused
multiply-add instructions (124 in `chronyd`), which round once instead of twice. Rust
never does this. With a fixed random seed, chrony's simulation scenarios are
deterministic run to run, and 9 of the 70 produce different logs with and without FMA:
the last-bit differences feed back through the regression and the clock loop.

Decision (2026-12-06): chrony-rs follows the C source's arithmetic, with no FMA, and the
tests use a reference built with `-ffp-contract=off`. Matching GCC's fusions with
`f64::mul_add` would tie the port to one compiler version's inlining and `-march`. The
difference from hydra's C build is recorded in QUIRKS.md. `EXTRA_CFLAGS=
tools/build-reference.sh DIR` builds the same code as hydra's binary, for comparisons.
libm calls (`exp`, `log`, `sqrt` and the rest) go to the same glibc libm in both.

## Layout

Upstream's code in scope is about 33,000 lines (64 objects; non-blank, non-comment
lines): everything the build above compiles into `chronyd` and `chronyc`. The plan is
one workspace, with a library crate holding the modules both programs share and the
daemon's modules:

| Path | What |
|---|---|
| `crates/chrony/src/bin/chronyd.rs` | `main.c` |
| `crates/chrony/src/bin/chronyc.rs` | `client.c`, `getdate.c` |
| `crates/chrony/src/` | one module per upstream file (`conf`, `ntp_core`, `sources`, `regress`...) |
| `crates/chrony/src/sys/` | every call into C: `adjtimex`, sockets and timestamping, the RTC and PHC ioctls, libcap, libseccomp, GnuTLS, Nettle, libedit |
| `crates/chrony/tests/` | differential tests and the harness |
| `contrib/gentoo/` | the ebuild, `net-misc/chrony-4.9_p9999` |
| `tools/` | the reference and clknetsim builds, the VM rehearsal's check |

## Testing

Three tiers, each running the C reference and the port side by side:

- **Simulation** with [clknetsim](https://github.com/mlichvar/clknetsim) (pinned in
  `tools/CLKNETSIM_COMMIT`), an LD_PRELOAD library that simulates clocks and a network,
  so a whole NTP network runs deterministically in a fraction of a second. chrony's 70
  `test/simulation` scenarios run unchanged with the same seeds, once with C's
  `chronyd` and once with Rust's in some of the nodes, and their logs, statistics,
  `chronyc` output and every node's packets are compared byte for byte
  (`tests/diff_sim.rs`); two C runs agree in all of them but 152-maxtxbuffers, which
  skips in hydra's build (it needs a debug build). gnutls's `certtool` isn't
  installed on hydra (USE=-tools), so 139-nts gets its keys and certificates from a
  stand-in (`tests/tools/certtool`) that makes them with openssl, deterministically.
- **Namespaces on the host:** a private user, network and mount namespace with fake NTP
  and NTS-KE servers and clients that send scripted and hostile packets, for parsing,
  authentication, rate limiting, cmdmon over the Unix socket and UDP, config and keys
  files, and `chronyc` against both daemons. The output, exit status, syslog, files
  written and packets sent are compared. chrony's `test/system` scripts run here too,
  where they don't need real root. What can't be compared byte for byte, NTS between C's
  and Rust's daemons over a real loopback with NTS-KE helpers, privops and the filter
  levels, is checked to work (`tests/nts_interop.rs`).
- **Root on a test VM:** steering the real clock, the RTC, the privilege drop to `ntp`
  with capabilities, and the seccomp filter levels; and the packaging rehearsal, which
  runs the installed package as an OpenRC service with hydra's configuration
  (`tools/vm-chronycheck.sh`).

## Roadmap

1. **Groundwork** (*done*, PR #2): the workspace and the namespace test harness; the
   config parser (every directive and its errors, `include`, `confdir`, `sourcedir` and
   its reloads), the keys file, logging, `util.c`, `cmdparse.c`, `nameserv.c` and the
   other support modules; `chronyd`'s command line and `-p`. Floating point: settled
   (see above). Tested with `chronyd -p` cases and a probe linked with the reference's
   own objects (`tests/tools/probe.c`), against its Rust twin.
2. **chronyc** (*done*, PR #3): the `candm.h` request and reply formats and `chronyc`
   complete: every command, its parsing and syntax errors, every report in plain,
   wide, CSV and `-n`/`-N` forms, `getdate.c` for `settime`, the request/reply protocol
   (retries, the fallback to protocol version 5, replies that don't fit), the Unix
   socket and UDP, and libedit through FFI. Tested against C's `chronyc`, both run under
   `fake-cmdmon` (a test tool that answers from a script and logs every request), so
   the requests sent and everything printed are compared. The message layouts are
   checked against C's sizes and offsets, and `getdate.c` (bison's tables and skeleton
   carried over) on a corpus in six time zones and 20,000 random token sequences. The
   daemon's side of cmdmon (`cmdmon.c`) mostly reports and steers the modules of phases
   3 to 6, so it lands with them, tested with C's `chronyc` against both `chronyd`s.
3. **A stratum-1 server** (*done*, PR #4): `chronyd` running with `local stratum 1`
   and no sources, as chrony's simulation scenarios run their servers. The daemon's
   frame (`main.c`, `sched.c`, `local.c`, the `sys_linux`/`sys_timex`/`sys_generic`/
   `sys_null` clock drivers, `reference.c` with `leapdb`, `smooth.c`), `socket.c`,
   `ntp_io` with kernel and HW timestamps (with `hwclock`, `regress` and `quantiles`),
   and the server side of NTP: parsing, symmetric-key authentication (MAC lengths,
   `sechash` hashes), extension fields, interleaved mode, client logging, rate limiting
   and KoD, access restrictions; `cmdmon.c`'s sockets, access and rate limiting and
   every request (those about sources answer as C does with none); `manual.c`. Tested
   with the clknetsim runner (`tests/diff_sim.rs`, with `tests/tools/strace-sim.c`
   choosing each node's `chronyd`): the scenarios run with Rust's servers and C's
   clients, whose logs, statistics and `chronyc` output must not change, and with each
   server's packets compared through clknetsim's pcap dumps; 62 of 68 scenarios have
   such a server, and C against C is the baseline. A scripted clknetsim node
   (`tests/tools/ntp-script.c`, scenarios `tests/sim/901`-`906`) sends what the
   scenarios don't: hostile and malformed packets, MACs of every kind, extension
   fields, interleaved sequences, rate limiting, access restrictions and every remote
   command. The daemon's life cycle (`tests/diff_chronyd.rs`) is compared outside the
   simulation. A mutation check (23 deliberate bugs) is caught except where the code
   can't be reached without sources or NTS. The seccomp filter waits for phase 7.
4. **Sources and the client side** (*done*, 2026-12-07): `ntp_core.c`'s client and
   peer modes, `ntp_sources.c` (with `nameserv_async.c`'s resolving thread), sample
   filtering, regression, source statistics, selection and combining, and `cmdmon.c`'s
   source requests. `sourcestats.c` and `samplefilt.c` are compared with C's through
   the probes on generated sample streams (`probe stats`). The scenarios run with
   every node Rust's except those whose configuration needs a later phase (the
   wrapper reads each node's configuration and arguments: refclocks, `rtcfile`, `-s`,
   `tempcomp`, NTS); only `124-tai` is left with C's nodes alone. A new scenario,
   `tests/sim/907-sourceopts`, takes what the upstream ones leave out to its limits:
   `minstratum`, `maxdelayratio` and `maxdelayquant` on jittery delays, a burst at a
   short polling interval, going offline and back online at once, and sources added
   with `chronyc`. A mutation check (42 deliberate bugs in the client side, sources and
   cmdmon) catches 38; the 4 missed need a reply valid as both a basic and an
   interleaved response, a delay exactly at a `maxdelayquant` step, a send failure
   during an online burst, or a selected source before the others in the source
   table.
5. **Clock** (*done*, 2026-12-07): `rtc.c` and the Linux RTC driver `rtc_linux.c`
   (the RTC's drift tracked from its update interrupts, the `rtcfile`, `-s` with the
   drift file's time as a floor, `rtcautotrim`, `trimrtc`, `writertc`, `rtcdata`, an
   RTC on local time through `hwclockfile`) and `tempcomp.c` (the quadratic and point
   forms, the sanity limit, the log). Steps, `makestep`, leap seconds, `rtcsync`, the
   drift file and the statistics logs came with phases 3 and 4 and run in the
   scenarios' Rust clients. `145-rtc` now runs Rust's nodes only, and a new scenario,
   `tests/sim/908-rtc-tempcomp`, adds an RTC on local time in a zone with daylight
   saving time (trimmed, relocked and written with `chronyc`, then `-s` from the saved
   and from a truncated `rtcfile`) and temperature compensation in both forms with its
   warnings. `cmdmon.c` is complete but for the refclock requests of phase 6. The
   real clock and RTC on a kernel (rather than clknetsim's) are checked in phase 8's
   VM rehearsal. A mutation check (32 deliberate bugs in the RTC driver, `tempcomp`
   and `rtcdata`) catches 26. The other 6 change nothing observable: a reference time
   that only counts times a rate that wasn't read, interpolation at exactly a point
   (where the segments meet), a correction far below the logged precision, an RTC read
   straddling a second (clknetsim's never do), and two one-second boundaries.
6. **Refclocks and hardware timestamping** (*done*, 2026-12-07): `refclock.c` (the
   median filter of samples, pulses with `pps`, `rate`, `lock`, `width` and
   `maxlockage`, `local` mode, `tai`, the refclocks log, `chronyc`'s reports and
   `offset`) and its drivers: SHM (System V shared memory), SOCK (a Unix datagram
   socket), PHC (with `nocrossts` and `extpps` on a pin) and RTC (update interrupts,
   or polling). PPS and SENSOR are their empty stubs, "not compiled in" as in hydra's
   build. `hwtimestamp` (`ntp_io_linux.c`) came with phase 3 and runs Rust's nodes in
   `133-hwtimestamp` and `142-ntpoverptp`. Every node of the refclock scenarios is
   now Rust's, so `C_ONLY` is empty. A new scenario, `tests/sim/909-refclocks`, has
   the scripted node send SOCK samples and pulses over clknetsim's Unix sockets:
   bad ones of every kind, forced and locked pulses near the width and lock limits,
   pulses over a period off, `local` mode keeping and losing its lock, pulses refused
   for a large root distance, a pulse refclock selected under the local reference, a
   step with samples in the filters, and the names and lock warnings of 17
   refclocks; `chronyc` reports them and changes an offset. Start-up cases in
   `tests/diff_chronyd.rs` (now in their own IPC namespace, so SHM segments stay the
   case's) cover unknown and stub drivers, bad driver options, `tai` without a leap
   second source, an RTC refclock with `rtcsync` or `rtcfile`, devices and sockets
   that can't be opened, with and without `optional`, and an RTC without
   interrupts. A mutation check (50 deliberate bugs in the refclocks, their drivers
   and `cmdmon`) catches 44. The other 6 can't change what clknetsim shows: a sanity
   check SOCK already makes, a lock limit within a microsecond, a local refclock's
   leap status (always its own), an SHM sample read twice (refused by the filter as
   not newer), the PHC clock model only `extpps` uses (clknetsim has no external
   timestamps) and RTC polling (its RTC always interrupts). `extpps` and a PHC on a
   NIC are checked in phase 8's VM rehearsal, where the hardware allows.
7. **NTS, privileges and hostile input** (*done*, 2026-12-07): `siv_nettle.c` (AES-SIV-CMAC
   and AES-GCM-SIV through nettle), `tls_gnutls.c`, the NTS-KE session state machine
   and records (`nts_ke_session.c`), the NTS-KE client and server (`nts_ke_client.c`,
   `nts_ke_server.c`: cookies, server keys with rotation and `ntsdumpdir`, the helper
   processes the server passes connections to, rate limiting), the NTS extension
   fields of NTP (`nts_ntp_auth.c`, `nts_ntp_client.c` with saved cookies,
   `nts_ntp_server.c`), NTS-KE's negotiated server and port changing a source's
   address, `chronyc authdata`, `privops.c` (names resolved in a helper at `-F 1`) and
   the seccomp filter (`-F`, the syscall, socket, `fcntl` and `ioctl` lists of C's,
   names resolved by libseccomp). The resolving thread is a plain pthread as in C,
   since `std::thread` calls `gettid()`, which level 1 doesn't allow. Every simulation
   scenario now runs (139-nts with a deterministic stand-in for `certtool`), so no
   node is left to C's and the runner's `C_ONLY` list is gone. A new scenario, `tests/sim/910-nts`, has the scripted node do
   NTS-KE over TLS (`ntp-script` links GnuTLS and nettle): requests with every kind of
   bad, missing, duplicated, unknown, oversized and misplaced record, cut into TLS
   records anywhere, then NTP requests with bad unique identifiers, cookies,
   placeholders and authenticators (NAKs and drops), cookies of rotated keys and the
   NTS-KE rate limit. Another, `tests/sim/911-nts-client`, turns the scripted node
   into a hostile NTS-KE and NTP server for an NTS client: 30 NTS-KE responses with
   errors, missing, duplicated and unknown records, cookies of every length, server
   and port negotiation (names with spaces, dots, an address), then NTP responses
   with a wrong, short or missing unique identifier, bad and missing authenticators,
   unencrypted and malformed fields, odd cookies, other modes and a NAK. Start-up cases in `tests/diff_chronyd.rs` cover certificates and
   keys (missing, garbage, swapped, world-readable), every way the server keys and the
   saved cookies can be bad, NTS with peers, and the filter levels. NTS between C's and
   Rust's daemons over a real loopback (`tests/nts_interop.rs`) runs both pairings and
   the filters at levels 1, 2 and -1 with NTS-KE helpers and privops, which clknetsim
   can't (it can't pass descriptors). On the test VM, as real root and as hydra runs
   it, a server (`-u ntp -F 2`, NTS-KE helpers) and a client (`-u ntp -F 1`, steering
   the clock) work in all four pairings of C's and Rust's, with the same users,
   capabilities (`cap_sys_time` alone in the client), filters and NTS state. A
   mutation check (53 deliberate bugs in NTS, privops and the filter) catches 41.
   The other 12 can't change what the tests see: checks of cookies only the server
   can make (their plaintext) and of lengths an earlier check or the caller already
   bounds (a field after the authenticator, nonce and padding limits, the response
   size, the authenticator's minimum size, SIV key lengths), an address family
   clknetsim's resolver never mixes, a trailing dot that resolves the same, a saved
   cookie time from the future (clamped to the run's own time), privops' `errno`
   after a failed resolution, and which filter denies a call no process makes and
   with which signal.
8. **Packaging (done, 2026-12-07; on hydra since 2026-12-08):** a Gentoo ebuild that installs the two Rust
   programs over C's, and a rehearsal on the test VM. hydra runs `chronyd` as
   `-u ntp -F 2`; the VM ran it the same way.
   [tools/vm-chronycheck.sh](tools/vm-chronycheck.sh) records:
   - the installed files and their modes, and `chronyd -p`
   - the service started, restarted and stopped through OpenRC
   - the daemon's user, capabilities and seccomp filter, and its sockets and run directory
   - synchronization with the pool
   - the reports and 21 control commands as root over the socket
   - `chronyc` as an unprivileged user over UDP (reports allowed, control commands "Not
     authorised") and over the socket (refused)
   - the drift file and the log

   It ran on C, on chrony-rs (twice, the second time with a reboot after it, after which
   the Rust `chronyd` came up from the default runlevel and synced), and on C again after
   the rollback. Each run differs from the others in the same ways only: the network's
   choices (selection order, the direction of the first step) and the frequency the
   previous run left (`Initial frequency` is logged only when there's no drift file and
   the kernel's frequency isn't zero).

Not planned: other operating systems' `sys_*.c`, `ntp_signd` (Samba, off in hydra's
build), the NSS and libtomcrypt hash back ends, and the PPS and SENSOR refclocks (PPS is
off in hydra's build and SENSOR is OpenBSD's; their empty stubs are ported, so either
refclock is a "not compiled in" error as in C).

## License

GPL-2.0-only, as chrony (see [LICENSE](LICENSE), upstream's `COPYING`).
