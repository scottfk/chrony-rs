# Security

chrony-rs reimplements `chronyd`, which starts as root, keeps the capabilities to set the
clock and bind privileged ports after dropping to its own user, and parses packets from
the network: NTP replies from public servers, NTS-KE sessions over TLS, and, when it
serves time, requests from anyone. Its results steer the system clock, which certificate
checks, logs, Kerberos and cron all trust. Security bugs here matter, even though this
is a hobby project.

## Status and supported versions

chrony-rs is pre-release (0.x). There are no maintained release branches: only the latest
`main` gets fixes.

## What counts as a security issue

- **Packet handling.** A crash, hang, memory growth or out-of-bounds access from NTP,
  NTS-KE or cmdmon packets; accepting a reply C would reject (wrong origin timestamp,
  failed MAC or NTS authentication, wrong mode or stratum), or anything that lets an
  off-path attacker shift the clock more easily than with C.
- **Authentication and keys.** Mistakes in symmetric-key MACs, NTS cookies or AEAD, or
  the TLS setup of NTS-KE; leaking key material.
- **Access control.** cmdmon commands accepted from where C would refuse them (`allow`,
  `cmdallow`, the Unix socket's permissions), or server-mode rate limiting that's weaker
  than C's.
- **Privileges.** Keeping more capabilities than C after the drop to the `ntp` user, a
  privops request the helper shouldn't serve, or a seccomp filter that allows more.
- **Memory safety.** Unsoundness in the `unsafe` code, or anything reachable from safe
  code that causes undefined behavior.
- **Divergence from upstream that weakens security.** For example, a check C does and
  chrony-rs skips.

Upstream behavior reproduced on purpose is listed in QUIRKS.md. If the same bug is also
in **upstream chrony**, please report it to the chrony maintainers as well (see
<https://chrony-project.org/>); upstream's fix is what chrony-rs will follow.

## How to report

For anything that could be exploited, **please don't put the details in a public issue.**
Email them to me instead:

    scone-void-baggage (at) duck (dot) com

(Replace `(at)` with `@` and `(dot)` with `.`, and remove the spaces.)

If you don't get a reply, open an issue on <https://github.com/scottfk/chrony-rs/issues>
that only says you've sent a security report, without any details.

Useful things to include: the commit you tested, the command line and config, the packets
involved (a capture is ideal), what happened, and what C does at the pinned release.

## What to expect

This is a spare-time project, so I can't promise a response time, but I'll acknowledge
security reports as soon as I can, fix confirmed bugs on `main`, and credit you in the
commit unless you'd rather I didn't.
