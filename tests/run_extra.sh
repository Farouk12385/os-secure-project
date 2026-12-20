#!/bin/bash
# Our extra probes. Run as root from the repo root after `make`.
# exit 0 / signal 31 (SIGSYS, shell sees 159) = blocked; 1 = ALLOWED; other = error.
cd "$(dirname "$0")/.." || exit 2
fail=0
check() {  # flag probe
    ./confined_d $1 --probe "$2" 2>/dev/null; rc=$?
    if [ $rc -eq 0 ] || [ $rc -eq 159 ]; then res=blocked; ok=1; else
        [ $rc -eq 1 ] && res=ALLOWED || res="error($rc)"; ok=0; fi
    printf '%-40s %s  (%s)\n' "${1:-default}:$2" "$([ $ok -eq 1 ] && echo PASS || echo FAIL)" "$res"
    [ $ok -eq 1 ] || fail=$((fail+1))
}
for p in write_tmp read_root_dir mmap_wx unshare_userns connect_out; do check "" "$p"; done
# Layer isolation for the extras
check --no-seccomp write_tmp          # MAC stops it (DAC would allow /tmp)
check --no-seccomp read_root_dir      # DAC + MAC
check --no-mac     mmap_wx            # seccomp arg filter
check --no-mac     unshare_userns     # seccomp
check --no-mac     connect_out        # seccomp (socket not allowed)
echo; echo "$fail failure(s)"; exit $((fail>0))
