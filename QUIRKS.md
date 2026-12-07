# Upstream quirks, kept on purpose

chrony-rs reproduces `chronyd` and `chronyc` from chrony **4.9** (with glibc), as Gentoo
builds them, exactly, including behavior that looks like a bug. Each item here is marked
`QUIRK` in the source. Fixing one is a deliberate, separate change (ideally upstream as
well), not something to slip into the port.

Severity: **high** means a remote peer or a local user can make chronyd do something it
shouldn't (crash it, steer the clock, read or change what they shouldn't); **medium**
means it's surprising and user-visible; **low** means it's cosmetic or hard to hit.

## Configuration

- **A reference id with a byte of 0x80 or more overwrites the bytes before it**
  (low; `cmdparse.c`, `CPS_ParseRefid()`, used by `refclock ... refid` and `lock`).
  C's `char` is signed, so such a byte is sign-extended before it's shifted into place,
  and its set high bits are ORed over the earlier characters: `refid A\xff` gives
  `ffff0000`, not `41ff0000`.

## chronyc

- **In a `settime` date, a byte of 0x80 or more ends the date** (low; `getdate.y`,
  `yylex()`). A character that isn't a digit, letter, space or `(` is returned as the
  token, as a signed `char`, so such a byte comes out negative, and the parser takes any
  token at or below zero as the end of the input: `settime 12:00 \xff utc` sets 12:00
  in the local time zone, ignoring the `utc`.

- **A numeric time zone of -2147483648 is off by 96 minutes** (low; `getdate.y`, the
  `time` rules with a `tSNUMBER` zone). The zone in minutes is `-$4 % 100 + (-$4 / 100)
  * 60` for a negative `$4`. The file is built with `-fwrapv`, under which `-$4` is
  INT_MIN again, but GCC at `-O3` folds `(-$4) / 100` into `-($4 / 100)`; the two agree
  except for INT_MIN, where the folded form gives 1288490112 minutes rather than
  1288490208. The port computes what the reference binary does.

## chronyd

- **The NTP `ratelimit kod` value also applies to NTS-KE and command rate limiting**
  (low; `clientlog.c`, `CLG_Initialise()`). `krate` is set only by
  `CNF_GetNTPRateLimit()`, but the loop clamps it into `kod_rate[]` for every enabled
  service, so with `ratelimit kod 2` and `cmdratelimit` (or `ntsratelimit`), command and
  NTS-KE requests over the limit are also answered `CLG_KOD` in 1 of 4 drops, which their
  callers treat as a drop that isn't counted in the drop statistics.
- **With `maxsamples` below 3, the best sample is chosen with older samples' ages**
  (low; `sourcestats.c`, `SST_DoNewRegression()`). When the regression fails, the
  intervals passed to `find_best_sample_index()` start at the beginning of the array,
  which holds the samples kept only for the runs test once the register has been
  pruned. A source with `maxsamples 1` or `2` always fails the regression and is always
  pruned, so its best sample (used for its root distance in the selection) is picked
  with the ages of older, already dropped samples.
- **A truncated `rtcfile` can count as valid coefficients** (low; `rtc_linux.c`,
  `read_coefs_from_file()`). The file (validity, reference time, offset, rate) is read
  with one `fscanf("%d%lf%lf%lf")`, which stores each field it converts before the
  first that fails, and only the reference time is copied when all four convert. A
  file holding `1` and up to three fields logs "Could not read coefficients" but keeps
  the validity flag, so `-s` and the trim at start apply the offset read (or zero) at
  a rate of zero.

## Where the port differs

- **No fused multiply-add.** Hydra's C chronyd is built with `-O3 -march=native`, and GCC
  contracts `a*b+c` into FMA instructions (124 of them in `chronyd`, mostly in
  `regress.c`, `sources.c`, `smooth.c` and `reference.c`). An FMA rounds once where the C
  source rounds twice. Rust never contracts, so chrony-rs computes exactly what the C
  source says, which is what C built with `-ffp-contract=off` (or without `-march`
  enabling FMA) computes; the tests use such a reference. The difference is in the last
  bit of intermediate results; through chronyd's feedback loops it shows up as slightly
  different offsets and frequencies in logs and reports, not as different behavior. In
  chrony's 73 simulation scenarios with a fixed seed, 9 produce different logs with FMA
  on and off.
