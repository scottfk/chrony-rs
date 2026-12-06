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
