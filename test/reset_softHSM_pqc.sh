#!/bin/bash

# (Re)create the test token of a SoftHSMv2 built by build_softhsm_pqc.sh.
# Uses a private softhsm2.conf in the prefix, so the system SoftHSM tokens
# are never touched. Same label, PIN and SO PIN as reset_softHSM.sh, so the
# existing tests run unchanged.
#
# use:
#   PREFIX=$PWD/softhsm-pqc test/reset_softHSM_pqc.sh
#   export SOFTHSM2_CONF=$PWD/softhsm-pqc/softhsm2.conf

set -euo pipefail

PREFIX="${PREFIX:-$PWD/softhsm-pqc}"
export SOFTHSM2_CONF="$PREFIX/softhsm2.conf"

rm -rf "$PREFIX/tokens"
mkdir -p "$PREFIX/tokens"
cat > "$SOFTHSM2_CONF" << EOF
directories.tokendir = $PREFIX/tokens
objectstore.backend = file
log.level = ERROR
slots.removable = false
EOF

"$PREFIX/bin/softhsm2-util" --init-token --free --label "A token" --pin 1234 --so-pin 123456
"$PREFIX/bin/softhsm2-util" --show-slots

echo "SOFTHSM2_CONF=$SOFTHSM2_CONF"
