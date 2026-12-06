#!/bin/bash
# build-clknetsim.sh - fetch and build clknetsim at the pinned commit, for the simulation tests
#
# 20261206 - Created by Claude (claude.ai, Anthropic) - scottfk
#
# Usage: tools/build-clknetsim.sh [DIR]
#
# DIR defaults to ../clknetsim (override the tests' copy with CLKNETSIM_PATH). clknetsim
# (https://github.com/mlichvar/clknetsim, GPL-2.0-or-later) is an LD_PRELOAD library and
# server that simulate clocks and a network, so chronyd runs deterministically against
# simulated NTP servers; chrony's test/simulation scenarios use it.

set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
dir=${1:-$here/../clknetsim}
commit=$(cat "$here/tools/CLKNETSIM_COMMIT")

if [[ ! -e $dir/.git ]]; then
	git clone -q https://github.com/mlichvar/clknetsim.git "$dir"
fi
cd "$dir"
if [[ $(git rev-parse HEAD) != $(git rev-parse "$commit^{commit}") ]]; then
	git checkout -q --detach "$commit"
fi
make -s -j"$(nproc)"
echo "clknetsim: $dir ($(git rev-parse --short HEAD))"
