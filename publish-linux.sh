#!/usr/bin/env bash
# Publishes Xrypt for x64 Linux the way the release does: one self-contained executable, release/linux-x64/Xrypt, with
# the documents that travel with it. tools/publish-release.sh does the work and says what it checks. The result runs, but
# it is not the bytes of the released archive; tools/repro-build.sh builds those. Run ./build.sh first, since a release
# runs the same unit tests before it publishes.
#
# Needs the .NET SDK named in global.json, and openssl for the runtime pack check.
#
# Usage: ./publish-linux.sh
set -euo pipefail
exec bash "$(dirname "$0")/tools/publish-release.sh" linux-x64
