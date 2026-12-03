#!/usr/bin/env bash

set -e
set -x
set -o pipefail

CC="${CC:-"clang19"}"
CXX="${CXX:-"clang++19"}"
CFLAGS="${CFLAGS:-"-g3 -O1 -Wall"}"
CXXFLAGS="${CXXFLAGS:-"${CFLAGS}"}"
OUT="${OUT:-"."}"

if [ -z "${LIB_FUZZING_ENGINE}" ]
then
  CFLAGS="${CFLAGS} -DFUZZ_STANDALONE"
  CXXFLAGS="${CXXFLAGS} -DFUZZ_STANDALONE"
fi

install_src_pkg() {
  local PKGNAME="${1}"
  mkdir -p /tmp/src/libfuzzer
  local TMPDIR="`mktemp -d /tmp/src/libfuzzer/${PKGNAME}.XXXXXXXX`"
  local TMPFILE="${TMPDIR}/time_hack.h"
  printf '#define _GNU_SOURCE\n#include <time.h>\n#define time(x) ({if((x) != NULL) *(time_t *)(x) = 0x69b30000; 0x69b30000;})\n'  > "${TMPFILE}"
  local OLD_PWD="`pwd`"
  cd ${TMPDIR}
  apt-get build-dep -y ${PKGNAME}
  if [ "${PKGNAME}" = libssl-dev ]
  then
    # Match the runtime package; only the instrumented static libraries are needed.
    apt-get install -y libssl3t64
    local SSL_VER
    SSL_VER="$(dpkg-query -W -f='${Version}' libssl3t64)"
    apt-get source "openssl=${SSL_VER}"
  else
    apt-get source "${PKGNAME}"
  fi
  cd ${2}-*
  (head -n 1 debian/rules; \
   echo "export CFLAGS=${CFLAGS} --include ${TMPFILE}"; \
   echo "export CXXFLAGS=${CXXFLAGS} --include ${TMPFILE}"; \
   echo "# Fortified calls (__memcpy_chk etc.) bypass sanitizer interceptors."; \
   echo "export CPPFLAGS=-U_FORTIFY_SOURCE"; \
   echo "export RANLIB=${RANLIB}"; \
   tail -n +2 debian/rules) > debian/_rules
  mv debian/_rules debian/rules
  chmod 755 debian/rules
  ln -sf /usr/bin/true /tmp/dh_dwz
  case "${PKGNAME}" in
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
  if ! PATH=/tmp:${PATH} DEB_BUILD_OPTIONS=nocheck dpkg-buildpackage -b -uc -us 2>&1 | \
   pv -fl -F "%t %b %p" -i 5 > ../build.log
  then
    tail -n 200 ../build.log
    cd "${OLD_PWD}"
    rm -rf ${TMPDIR}
    exit 1
  fi
  cd -
  if [ "${PKGNAME}" = libssl-dev ]
  then
    dpkg -i libssl-dev_*.deb
  else
    dpkg -i *.deb
  fi
  cd ${OLD_PWD}
  rm -rf ${TMPDIR}
}

AR="llvm-ar"
RANLIB="llvm-ranlib"
NM="llvm-nm"
STRIP="llvm-strip"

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

LD="lld"
LD_BIN="ld.lld"
LDFLAGS="${LDFLAGS} -fuse-ld=${LD}"

CFLAGS="${CFLAGS} -DRTPP_DEBUG_refcnt=1"
CXXFLAGS="${CXXFLAGS} -DRTPP_DEBUG_refcnt=1"

if ! AR="${AR}" RANLIB="${RANLIB}" NM="${NM}" STRIP="${STRIP}" \
 LDFLAGS="${LDFLAGS}" CFLAGS="${CFLAGS}" ./configure --enable-librtpproxy \
  --enable-lto --enable-silent --disable-noinst --disable-debug
then
  cat config.log
  exit 1
fi
for dir in libexecinfo libucl libre libRTQueue external/libelperiodic/src libxxHash modules
do
  make -C ${dir} all
done
make -C src librtpproxy.la

CFLAGS="${CFLAGS} -flto -fPIE -fPIC -fvisibility=hidden"
CXXFLAGS="${CXXFLAGS} -flto -fPIE -fPIC -fvisibility=hidden"
RTPPLIB="src/.libs/librtpproxy.a"

for src in rfz_chunk.c rfz_command.c rfz_utils.c
do
  obj="${OUT}/${src%.*}.o"
  src=scripts/fuzz/${src}
  ${CC} ${CFLAGS} -Isrc -o ${obj} -c ${src}
  OBJS="${OBJS} ${obj}"
done

ALL="command_parser rtp_parser rtcp_parser rtp_session config_file"
OBJS0="${OBJS}"
for fz in ${ALL}
do
  obj="${OUT}/fuzz_${fz}.o"
  ${CC} ${CFLAGS} -Isrc -Imodules/acct_rtcp_hep \
   -o "${obj}" -c scripts/fuzz/fuzz_${fz}.c
  OBJS="${OBJS0} ${obj}"

  case "${fz}" in
  rtp_parser)
      LIBRTPP="${RTPPLIB}"
      ;;
  *)
      LIBRTPP="-Wl,--whole-archive ${RTPPLIB} -Wl,--no-whole-archive"
      ;;
  esac

  ${CXX} ${CXXFLAGS} ${LDFLAGS} -o ${OUT}/fuzz_${fz} \
   ${OBJS} ${LIBRTPP} -lm ${LIBSRTP} ${LIB_FUZZING_ENGINE}

  for suff in dict options
  do
    if [ -e scripts/fuzz/fuzz_${fz}.${suff} ]
    then
      cp scripts/fuzz/fuzz_${fz}.${suff} ${OUT}
    fi
  done
done

# fuzz_config_file support: ship the module DSOs next to the fuzzers so that
# seed corpora with relative "load" paths can exercise the module
# configuration loading paths (dlopen + module conf parsing), and pack the
# seed corpus from the existing UCL test fixtures plus the fuzzer-specific
# seeds.
if [ -e modules/Makefile -a -d scripts/fuzz/config_fuzzer_seeds ]
then
  for mod in acct_csv acct_rtcp_hep ice_lite catch_dtmf
  do
    if [ -e modules/${mod}/.libs/rtpp_${mod}.so ]
    then
      cp -p modules/${mod}/.libs/rtpp_${mod}.so ${OUT}/
    fi
  done
  SEEDTMP="`mktemp -d ${OUT}/cfg_seed_corpus.XXXXXXXX`"
  cp tests/acct_rtcp_hep/*.conf tests/forwarding/rtpproxy.conf \
     tests/libucl/libucl_test*.conf scripts/fuzz/config_fuzzer_seeds/*.conf \
     "${SEEDTMP}/"
  (cd "${SEEDTMP}" && zip -q -r "${OUT}/fuzz_config_file_seed_corpus.zip" .)
  rm -rf "${SEEDTMP}"
fi

if [ "${OUT}" != "." ]
then
  cp -Rp ${OUT} build-out
fi
