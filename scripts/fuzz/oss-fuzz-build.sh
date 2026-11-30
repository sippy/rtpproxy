#!/bin/sh

# The build below is the legacy body that the google/oss-fuzz wrapper
# (projects/rtpproxy/build.sh) patches in a /tmp copy: its inline python
# patcher asserts exact text in this file and would fail otherwise.
# Execution is redirected to oss-fuzz-buildNG.sh before any of it runs,
# so the body is dead code kept only for patcher compatibility until the
# open cleanup PR on the oss-fuzz side lands; then it can be deleted.
exec bash ./scripts/fuzz/oss-fuzz-buildNG.sh "$@"

#!/bin/sh

# OSS-Fuzz can execute a temporary copy of this script from the repo root.
if [ -r /etc/os-release ] && (. /etc/os-release; [ "${ID}:${VERSION_ID}" = ubuntu:24.04 ])
then
  exec bash ./scripts/fuzz/oss-fuzz-build-noble.sh "$@"
fi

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
  apt-get source ${PKGNAME}
  cd ${2}-*
  (head -n 1 debian/rules; \
   echo "export CFLAGS=${CFLAGS} --include ${TMPFILE}"; \
   echo "export CXXFLAGS=${CXXFLAGS} --include ${TMPFILE}"; \
   echo "export RANLIB=${RANLIB}"; \
   tail -n +2 debian/rules) > debian/_rules
  mv debian/_rules debian/rules
  chmod 755 debian/rules
  ln -sf /usr/bin/true /tmp/dh_dwz
  local PNAME="${PKGNAME}.patch"
  local PPATH="${OLD_PWD}/scripts/fuzz/${PNAME}"
  if [ -e "${PPATH}" ]
  then
    cp "${PPATH}" debian/patches
    echo "${PNAME}" >> debian/patches/series
  fi
  if ! PATH=/tmp:${PATH} DEB_BUILD_OPTIONS=nocheck dpkg-buildpackage -uc -us 2>&1 | \
   pv -fl -F "%t %b %p" -i 5 > ../build.log
  then
    tail -n 200 ../build.log
    cd "${OLD_PWD}"
    rm -rf ${TMPDIR}
    exit 1
  fi
  cd -
  dpkg -i *.deb
  cd ${OLD_PWD}
  rm -rf ${TMPDIR}
}

AR="llvm-ar"
RANLIB="llvm-ranlib"
NM="llvm-nm"
STRIP="llvm-strip"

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

ALL="command_parser rtp_parser rtcp_parser rtp_session config_file hep_rtcp"
OBJS0="${OBJS}"
for fz in ${ALL}
do
  obj="${OUT}/fuzz_${fz}.o"
  case "${fz}" in
  hep_rtcp)
      FZ_INC="-Iexternal/hepconnector -Iexternal/libucl/include"
      ;;
  *)
      FZ_INC=""
      ;;
  esac

  ${CC} ${CFLAGS} -Isrc -Imodules/acct_rtcp_hep ${FZ_INC} \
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

# fuzz_hep_rtcp support: pack a seed corpus of RTCP compound packets (SR/RR
# with report blocks, SDES chunks, BYE, APP, padding, malformed variants)
# plus sockaddr-framed module-path inputs for the HEP capture fuzzer.
if [ -e scripts/fuzz/gen_hep_rtcp_seeds.py ]
then
  SEEDTMP="`mktemp -d ${OUT}/hep_seed_corpus.XXXXXXXX`"
  python3 scripts/fuzz/gen_hep_rtcp_seeds.py "${SEEDTMP}"
  (cd "${SEEDTMP}" && zip -q -r "${OUT}/fuzz_hep_rtcp_seed_corpus.zip" .)
  rm -rf "${SEEDTMP}"
fi

if [ "${OUT}" != "." ]
then
  cp -Rp ${OUT} build-out
fi

if [ "${OS}" != "FreeBSD" -a "${SANITIZER}" != "introspector" ]
then
  apt-get reinstall -y libssl1.1
fi
