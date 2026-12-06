#!/bin/bash
# build-reference.sh - build upstream C chrony at the pinned release, for the differential tests
#
# 20261206 - Created by Claude (claude.ai, Anthropic) - scottfk
#
# Usage: tools/build-reference.sh [DIR]
#
# DIR defaults to ../chrony (next to this checkout), which is where the tests
# look (override with CHRONY_REFERENCE=/path/to/chrony). DIR is a git import of
# the chrony-4.9 release tarball (tag chrony-4.9) plus the ebuild's src_prepare
# (two Gentoo patches and the /etc/chrony/chrony.conf sed; tag gentoo-4.9).
# The configure flags are net-misc/chrony-4.9's for hydra's
# USE="caps cmdmon nettle nts phc readline refclock rtc seccomp sechash
#      -debug -libtomcrypt -nss -pps -samba -selinux".
#
# The tests need a reference without fused multiply-adds: with -march=native GCC
# contracts a*b+c into FMA instructions (124 in chronyd), which round differently
# from the C source's arithmetic, and Rust never contracts. So EXTRA_CFLAGS, which
# is appended to hydra's CFLAGS, defaults to -ffp-contract=off (see README,
# "Floating point"). EXTRA_CFLAGS= (empty) builds the same code as hydra's chronyd.

set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
dir=${1:-$here/../chrony}
tag=$(cat "$here/tools/REFERENCE_TAG")

if [[ ! -e $dir/.git ]]; then
	echo "build-reference: $dir is not the git import (see README, Reference)" >&2
	exit 1
fi
cd "$dir"
if [[ $(git rev-parse HEAD) != $(git rev-parse "$tag^{commit}") ]]; then
	echo "build-reference: $dir is not at $tag" >&2
	exit 1
fi
extra=${EXTRA_CFLAGS--ffp-contract=off}
if [[ ! -f Makefile ]]; then
	# As the ebuild: tc-export CC, fixed SOURCE_DATE_EPOCH, not autotools.
	CC=${CC:-x86_64-pc-linux-gnu-gcc} \
	CFLAGS="${CFLAGS:--O3 -pipe -march=native}${extra:+ $extra}" \
	LDFLAGS="${LDFLAGS:--Wl,-O1 -Wl,--as-needed -Wl,-z,pack-relative-relocs}" \
	SOURCE_DATE_EPOCH=1607976314 \
	./configure --enable-scfilter --without-tomcrypt --without-nss \
		--chronysockdir=/run/chrony --docdir=/usr/share/doc/chrony-4.9 \
		--mandir=/usr/share/man --prefix=/usr --sysconfdir=/etc/chrony \
		--with-hwclockfile=/etc/adjtime --with-pidfile=/run/chrony/chronyd.pid \
		>config.out
fi
make -s -j"$(nproc)" all >/dev/null 2>&1 || make -s -j"$(nproc)" all
echo "reference: $dir (chronyd, chronyc; CFLAGS $(sed -n 's/^CFLAGS = //p' Makefile))"
