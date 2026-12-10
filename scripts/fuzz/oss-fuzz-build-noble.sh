#!/bin/sh
#
# Ubuntu 24.04 (Noble) entry point, kept for the dispatch stanza in
# oss-fuzz-build.sh and for direct invocations. It is a thin wrapper
# around the unified build (oss-fuzz-buildNG.sh), which selects the
# Noble-specific source-package hooks from /etc/os-release.
exec bash ./scripts/fuzz/oss-fuzz-buildNG.sh "$@"
