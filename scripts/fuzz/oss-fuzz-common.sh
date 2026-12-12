#
# Shared OSS-Fuzz build logic, sourced (not executed) from
# oss-fuzz-build.sh and oss-fuzz-build-noble.sh. The entry script must
# first define the distribution-specific hooks, then source this file
# from the repository root; the rest of the build is identical for both
# distributions and runs immediately:
#   fuzz_os_setup                 apt source setup, package installs and
#                                 the LIBSRTP definition (required)
#   fuzz_src_fetch <pkg>          fetch a source package
#                                 (default: apt-get source <pkg>)
#   fuzz_src_patch <pkg>          per-package source tree patching, run
#                                 from the extracted package directory
#                                 (default: none)
#   fuzz_src_rules_extra          extra lines injected into debian/rules
#                                 after the CFLAGS/CXXFLAGS exports
#                                 (default: none)
#   fuzz_src_install_debs <pkg>   install the built debs
#                                 (default: dpkg -i *.deb)
#   FUZZ_BUILD_PKG_FLAGS          dpkg-buildpackage flags
#                                 (default: -uc -us)
#
# New fuzzers: add their name to ALL (one per line) and, when they need
# it, call pack_seed_corpus() once for the seed corpus generator.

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

if ! type fuzz_src_fetch >/dev/null 2>&1; then
fuzz_src_fetch() {
  apt-get source "${1}"
}
fi

if ! type fuzz_src_patch >/dev/null 2>&1; then
fuzz_src_patch() {
  :
}
fi

if ! type fuzz_src_rules_extra >/dev/null 2>&1; then
fuzz_src_rules_extra() {
  :
}
fi

if ! type fuzz_src_install_debs >/dev/null 2>&1; then
fuzz_src_install_debs() {
  dpkg -i *.deb
}
fi

FUZZ_BUILD_PKG_FLAGS="${FUZZ_BUILD_PKG_FLAGS:--uc -us}"

install_src_pkg() {
  local PKGNAME="${1}"
  mkdir -p /tmp/src/libfuzzer
  local TMPDIR="`mktemp -d /tmp/src/libfuzzer/${PKGNAME}.XXXXXXXX`"
  local TMPFILE="${TMPDIR}/time_hack.h"
  printf '#define _GNU_SOURCE\n#include <time.h>\n#define time(x) ({if((x) != NULL) *(time_t *)(x) = 0x69b30000; 0x69b30000;})\n'  > "${TMPFILE}"
  local OLD_PWD="`pwd`"
  cd ${TMPDIR}
  apt-get build-dep -y ${PKGNAME}
  fuzz_src_fetch "${PKGNAME}"
  cd ${2}-*
  (head -n 1 debian/rules; \
   echo "export CFLAGS=${CFLAGS} --include ${TMPFILE}"; \
   echo "export CXXFLAGS=${CXXFLAGS} --include ${TMPFILE}"; \
   fuzz_src_rules_extra; \
   echo "export RANLIB=${RANLIB}"; \
   tail -n +2 debian/rules) > debian/_rules
  mv debian/_rules debian/rules
  chmod 755 debian/rules
  ln -sf /usr/bin/true /tmp/dh_dwz
  fuzz_src_patch "${PKGNAME}"
  if ! PATH=/tmp:${PATH} DEB_BUILD_OPTIONS=nocheck dpkg-buildpackage ${FUZZ_BUILD_PKG_FLAGS} 2>&1 | \
   pv -fl -F "%t %b %p" -i 5 > ../build.log
  then
    tail -n 200 ../build.log
    cd "${OLD_PWD}"
    rm -rf ${TMPDIR}
    exit 1
  fi
  cd -
  fuzz_src_install_debs "${PKGNAME}"
  cd ${OLD_PWD}
  rm -rf ${TMPDIR}
}

# Pack a seed corpus for a generator-based fuzzer: run the generator
# script with python3 into a scratch directory and zip it to
# ${OUT}/fuzz_<fuzzer>_seed_corpus.zip.
pack_seed_corpus() {
  local FZ="${1}" GEN="${2}" SEEDTMP
  SEEDTMP="`mktemp -d ${OUT}/seed_corpus_${FZ}.XXXXXXXXXX`"
  python3 "${GEN}" "${SEEDTMP}"
  (cd "${SEEDTMP}" && zip -q -r "${OUT}/fuzz_${FZ}_seed_corpus.zip" .)
  rm -rf "${SEEDTMP}"
}

if ! type fuzz_os_setup >/dev/null 2>&1; then
  echo "oss-fuzz-common.sh: fuzz_os_setup must be defined by the entry script" >&2
  exit 1
fi

AR="llvm-ar"
RANLIB="llvm-ranlib"
NM="llvm-nm"
STRIP="llvm-strip"

fuzz_os_setup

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

# One fuzzer name per line so that new targets are appended without
# touching the existing lines.
ALL="
command_parser
rtp_parser
rtcp_parser
rtp_session
config_file
command_stream
hep_rtcp
rtp_record
"
# fuzz_hep_rtcp drives the HEP frame builder/sender from external/hepconnector
# and the RTCP -> JSON converter, which parses with libucl.
FUZZ_INC_hep_rtcp="-Iexternal/hepconnector -Iexternal/libucl/include"
OBJS0="${OBJS}"
# Per-fuzzer extra include paths: set FUZZ_INC_<fuzzer> (e.g.
# FUZZ_INC_hep_rtcp="-Iexternal/hepconnector -Iexternal/libucl/include")
# to extend the compile line of that fuzzer only; fuzzers without a
# FUZZ_INC_ variable get no extra paths.
for fz in ${ALL}
do
  obj="${OUT}/fuzz_${fz}.o"
  eval FZ_INC="\${FUZZ_INC_${fz}:-}"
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

# fuzz_command_stream shares its command vocabulary with
# fuzz_command_parser; libFuzzer dicts cannot reference other files, so
# compose the shipped dict from the parser's dict plus the
# stream-specific framing tokens kept in the repo.
if [ -e scripts/fuzz/fuzz_command_stream.dict ]
then
  cat scripts/fuzz/fuzz_command_parser.dict scripts/fuzz/fuzz_command_stream.dict > \
    "${OUT}/fuzz_command_stream.dict"
fi

# fuzz_command_stream support: pack a seed corpus of newline-framed
# control protocol streams (well-formed commands, partial framing, lines
# split across 8KB inbuf reads, CRLF, oversized lines) exercising the
# stream layer the command_parser target skips.
pack_seed_corpus command_stream scripts/fuzz/gen_command_stream_seeds.py

# fuzz_rtp_record support: pack the seed corpus (recording-name variants,
# record types, pcap/ad-hoc modes, the "R" command path).
pack_seed_corpus rtp_record scripts/fuzz/gen_rtp_record_seeds.py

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

# fuzz_rtp_session support: pack a seed corpus of structurally valid RTP
# streams (valid headers, NAT source-address changes, sequence/timestamp
# anomalies including wraparound, padding/CSRC variants) so the relay,
# analyzer and resizer logic is reachable from the first fuzzing iteration
# instead of staying behind RTP header validation.
pack_seed_corpus rtp_session scripts/fuzz/gen_rtp_session_seeds.py

# fuzz_hep_rtcp support: pack a seed corpus of RTCP packets (SR/RR/SDES/BYE/
# APP, padding, malformed variants) framed as [sockaddr_in][payload] chunks
# for the HEP capture fuzzer.
pack_seed_corpus hep_rtcp scripts/fuzz/gen_hep_rtcp_seeds.py

if [ "${OUT}" != "." ]
then
  cp -Rp ${OUT} build-out
fi
