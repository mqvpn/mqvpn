#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
#
# apt-get update, then apt-get with the arguments given, for the CI jobs on
# GitHub's Ubuntu runners. Run as root:
#   sudo scripts/ci_apt.sh install -y <package>...
#
# The package lists come from the Ubuntu archive only. The runner image also
# lists packages.microsoft.com, which serves nothing these jobs install and
# can fail apt-get update: it answered 403 for its InRelease file, and
# apt-get update exited with status 100 ("The repository ... is no longer
# signed"). So every source file that names neither the Ubuntu archive nor
# the runner's mirror list is deleted first.
#
# apt retries a failed download and gives up on a stalled connection after
# 30 s; the update and the apt-get command as a whole (a mirror caught in
# the middle of a sync, say) run again, three times at most.
set -euo pipefail

opts=(
    -o Acquire::Retries=3
    -o Acquire::http::Timeout=30
    -o Acquire::https::Timeout=30
    -o DPkg::Lock::Timeout=60
)
export DEBIAN_FRONTEND=noninteractive

# The Azure mirror is often throttled and stalls apt for 10+ minutes.
if [ -f /etc/apt/apt-mirrors.txt ]; then
    sed -i '/azure.archive.ubuntu.com/d' /etc/apt/apt-mirrors.txt
fi
find /etc/apt/sources.list.d -type f ! -exec grep -qE 'ubuntu\.com|mirror\+file:' {} \; \
    -print -delete

for attempt in 1 2 3; do
    if apt-get "${opts[@]}" update && apt-get "${opts[@]}" "$@"; then
        exit 0
    fi
    if [ "$attempt" -lt 3 ]; then
        echo "apt-get failed (attempt $attempt of 3); retrying in 10 s" >&2
        sleep 10
    fi
done
exit 1
