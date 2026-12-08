#!/bin/bash

# Build SoftHSMv2 with ML-DSA, ML-KEM and SLH-DSA support into a private
# prefix, for the PKCS#11 v3.2 tests. Nothing is installed system wide.
#
# use:
#   PREFIX=$PWD/softhsm-pqc test/build_softhsm_pqc.sh
#
# environment:
#   PREFIX            install prefix (default: ./softhsm-pqc)
#   SOFTHSM_COMMIT    SoftHSMv2 commit to build (default: pinned below)
#   OPENSSL_ROOT_DIR  OpenSSL >= 3.5 to build against (default: let CMake
#                     find it; on macOS use "$(brew --prefix openssl@3)")
#   JOBS              parallel build jobs (default: 4)

set -euo pipefail

SOFTHSM_REPO="${SOFTHSM_REPO:-https://github.com/softhsm/SoftHSMv2.git}"
SOFTHSM_COMMIT="${SOFTHSM_COMMIT:-8791ac1c497eb7e106b6a07a96954aca1184b137}"
PREFIX="${PREFIX:-$PWD/softhsm-pqc}"
OPENSSL_ROOT_DIR="${OPENSSL_ROOT_DIR:-}"
JOBS="${JOBS:-4}"

src="$(mktemp -d)"
trap 'rm -rf "$src"' EXIT

echo "Building SoftHSMv2 $SOFTHSM_COMMIT into $PREFIX"
git clone --quiet --filter=blob:none "$SOFTHSM_REPO" "$src"
git -C "$src" checkout --quiet --detach "$SOFTHSM_COMMIT"

cmake_args=(
	-S "$src"
	-B "$src/build"
	-DCMAKE_INSTALL_PREFIX="$PREFIX"
	# keep softhsm2.conf and the token directory inside the prefix,
	# otherwise the install writes to /etc and /var/lib
	-DCMAKE_INSTALL_SYSCONFDIR="$PREFIX/etc"
	-DCMAKE_INSTALL_LOCALSTATEDIR="$PREFIX/var"
	# do not register the module with p11-kit: that installs a file
	# outside the prefix (e.g. /opt/homebrew/etc/pkcs11/modules)
	-DENABLE_P11_KIT=OFF
	-DWITH_CRYPTO_BACKEND=openssl
	-DENABLE_MLDSA=ON
	-DENABLE_MLKEM=ON
	-DENABLE_SLHDSA=ON
	-DBUILD_TESTS=OFF
)
if [ -n "$OPENSSL_ROOT_DIR" ]
then
	cmake_args+=(-DOPENSSL_ROOT_DIR="$OPENSSL_ROOT_DIR")
fi

cmake "${cmake_args[@]}" | tee "$src/cmake.log"

# fail early if the OpenSSL found has no PQC support
for algo in ML-DSA ML-KEM SLH-DSA
do
	if ! grep -q "OpenSSL: Found $algo" "$src/cmake.log"
	then
		echo "ERROR: OpenSSL without $algo support (need OpenSSL >= 3.5)" >&2
		exit 1
	fi
done

cmake --build "$src/build" -j "$JOBS"
cmake --install "$src/build"

for lib in "$PREFIX/lib/softhsm/libsofthsm2.so" "$PREFIX/lib/softhsm/libsofthsm2.dylib"
do
	if [ -f "$lib" ]
	then
		echo "PYKCS11LIB=$lib"
	fi
done
