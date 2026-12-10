#!/bin/sh
#
# Unified OSS-Fuzz build entry point, run from the repository root.
#
# oss-fuzz-build.sh redirects here (and the Ubuntu 24.04 dispatch in it
# does as well), so this is the only build implementation. It selects
# the distribution-specific source-package hooks from /etc/os-release:
#   - Ubuntu 24.04 (Noble): libssl3t64-pinned OpenSSL source, the
#     OpenSSL/libsrtp2 source seds (static NSS archives are not
#     available), binary-only debs (-b), CPPFLAGS without _FORTIFY_SOURCE,
#     and the introspector dynamic-libsrtp2 branch;
#   - legacy images (and FreeBSD): the scripts/fuzz/<pkg>.patch files
#     applied to the Debian source trees, full-package builds, and the
#     trailing libssl1.1 runtime reinstall.
#
# Everything else (install_src_pkg, pack_seed_corpus, the fuzzer build
# loop with FUZZ_INC_<fuzzer> include hooks and the one-name-per-line
# ALL list, seed corpus packing, build-out copy) lives in
# oss-fuzz-common.sh, which is sourced last and runs immediately.

set -e
set -x
set -o pipefail

# The script always runs from the repository root (same assumption as the
# dispatch in oss-fuzz-build.sh); hooks run from the extracted package
# directory and need the root to find scripts/fuzz/*.patch.
FUZZ_ROOT="`pwd`"

#
# Ubuntu 24.04 (Noble) hooks
#
if [ -r /etc/os-release ] && (. /etc/os-release; [ "${ID}:${VERSION_ID}" = ubuntu:24.04 ])
then
FUZZ_DISTRO=noble
fuzz_src_fetch() {
  if [ "${1}" = libssl-dev ]
  then
    # Match the runtime package; only the instrumented static libraries are needed.
    apt-get install -y libssl3t64
    local SSL_VER
    SSL_VER="$(dpkg-query -W -f='${Version}' libssl3t64)"
    apt-get source "openssl=${SSL_VER}"
  else
    apt-get source "${1}"
  fi
}

fuzz_src_rules_extra() {
  echo "# Fortified calls (__memcpy_chk etc.) bypass sanitizer interceptors."
  echo "export CPPFLAGS=-U_FORTIFY_SOURCE"
}

fuzz_src_patch() {
  case "${1}" in
  libssl-dev)
    if [ "${SANITIZER}" = memory ]
    then
      # The x86 assembly calls OPENSSL_cpuid_setup from .init, before MSan
      # maps its shadow memory. Use the instrumentable C implementation.
      sed -i '/^CONFARGS[[:space:]]*=/s/$/ no-asm/' debian/rules
      grep -Eq '^CONFARGS[[:space:]]*=.* no-asm$' debian/rules
    fi
    # time_hack.h supplies time(); don't declare it again in the OpenSSL fuzzers.
    sed -i 's/^#if !defined(_WIN32)$/#if !defined(_WIN32) \&\& !defined(time)/' \
      fuzz/client.c fuzz/server.c
    grep -q '!defined(time)' fuzz/client.c
    grep -q '!defined(time)' fuzz/server.c
    ;;
  libsrtp2-dev)
    # Ubuntu defaults to NSS, which does not ship the static archives we need.
    sed -i 's/--enable-nss/--enable-openssl/g' debian/rules
    sed -i 's/libnss3-dev/libssl-dev/g' debian/control
    sed -i 's/$(CC) -shared/$(CC) $(CFLAGS) -shared/g' Makefile.in
    grep -q -- '--enable-openssl' debian/rules
    grep -q '$(CC) $(CFLAGS) -shared' Makefile.in
    ;;
  esac
}

FUZZ_BUILD_PKG_FLAGS="-b -uc -us"

fuzz_src_install_debs() {
  if [ "${1}" = libssl-dev ]
  then
    dpkg -i libssl-dev_*.deb
  else
    dpkg -i *.deb
  fi
}

fuzz_os_setup() {
  sed -i 's/^Types:[[:space:]]*deb[[:space:]]*$/Types: deb deb-src/' \
    /etc/apt/sources.list.d/ubuntu.sources
  apt-get -y update -qq
  apt-get install -y file pkg-config pv
  ldconfig
  if [ "${SANITIZER}" = "introspector" ]
  then
    # The distro's uninstrumented libsrtp2 uses NSS.
    apt-get install -y libsrtp2-dev
    LIBSRTP="-L/usr/lib/x86_64-linux-gnu $(pkg-config --libs libsrtp2) -lssl -lcrypto -lpthread"
  else
    install_src_pkg libssl-dev openssl
    install_src_pkg libsrtp2-dev libsrtp2
    LIBSRTP="-L/usr/lib/x86_64-linux-gnu \
     -Wl,-Bstatic $(pkg-config --libs --static libsrtp2) -lssl -lcrypto \
     -Wl,-Bdynamic -lpthread"
  fi
}
else
#
# Legacy images (pre-Noble Ubuntu) and FreeBSD
#
FUZZ_DISTRO=legacy
fuzz_src_patch() {
  local PNAME="${1}.patch"
  local PPATH="${FUZZ_ROOT}/scripts/fuzz/${PNAME}"
  if [ -e "${PPATH}" ]
  then
    cp "${PPATH}" debian/patches
    echo "${PNAME}" >> debian/patches/series
  fi
}

fuzz_os_setup() {
  OS="`uname -s`"
  if [ "${OS}" != "FreeBSD" ]
  then
    APT_INSTALL="apt-get install -y"
    APT_UPDATE="apt-get -y update -qq"
    perl -pi -e 's|^# deb-src|deb-src|' /etc/apt/sources.list
    ${APT_UPDATE}
    ${APT_INSTALL} file pkg-config pv
    ldconfig
    if [ "${SANITIZER}" != "introspector" ]
    then
      install_src_pkg libssl-dev openssl
      install_src_pkg libsrtp2-dev libsrtp2
    else
      ${APT_INSTALL} libsrtp2-dev
    fi
    LIBSRTP="-L/usr/lib/x86_64-linux-gnu \
     -Wl,-Bstatic `pkg-config --libs --static libsrtp2` -lssl -lcrypto \
     -Wl,-Bdynamic -lpthread"
  else
    LIBSRTP="-L/usr/local/lib -lsrtp2 -lssl -lcrypto -lpthread"
  fi
}
fi

. ./scripts/fuzz/oss-fuzz-common.sh

# The legacy runtime ships libssl1.1, which the instrumented source build
# overwrote; put it back. (Noble has no libssl1.1, only libssl3t64.)
if [ "${FUZZ_DISTRO}" = legacy -a "${OS}" != "FreeBSD" -a "${SANITIZER}" != "introspector" ]
then
  apt-get reinstall -y libssl1.1
fi
