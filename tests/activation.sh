#!/usr/bin/env bash
# Root-only Linux integration test. Hooks and traffic stay in private namespaces.
set -euo pipefail
source_dir=$(realpath "${1:-$(dirname "$0")/..}")
dir=$(mktemp -d)
pins=$(mktemp -d /sys/fs/bpf/shirudoTestXXXXXX)
client=shield-client-$$
origin=shield-origin-$$
cleanup() {
    if [[ -n ${http_pid:-} ]]; then kill "$http_pid" 2>/dev/null || true; fi
    ip netns del "$client" 2>/dev/null || true
    ip netns del "$origin" 2>/dev/null || true
    rm -rf -- "$dir" "$pins"
}
trap cleanup EXIT
mkdir "$dir/bundle" "$dir/bin"
for file in Makefile activate-shield.py avelix-shield-agent.py seed-bpf-maps.py install.sh install-deps.sh xdp_ddos.{h,bpf.c}; do
    cp "$source_dir/$file" "$dir/bundle/"
done
ip netns add "$origin"
ip netns add "$client"
ip -n "$client" link add shield type veth peer name src netns "$origin"
ip -n "$client" addr add 192.0.2.1/24 dev shield
ip -n "$origin" addr add 192.0.2.2/24 dev src
ip -n "$client" link set shield up
ip -n "$origin" link set src up
dd if=/dev/urandom of="$dir/file" bs=1M count=2 status=none
cat >"$dir/origin.py" <<'PYHTTP'
import http.server
import os
from pathlib import Path
import sys
import time

os.chdir(sys.argv[1])


class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/held":
            return super().do_GET()
        payload = Path("file").read_bytes()
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload[:65536])
        self.wfile.flush()
        Path("transfer-started").touch()
        while not Path("continue-transfer").exists():
            time.sleep(0.02)
        self.wfile.write(payload[65536:])


http.server.ThreadingHTTPServer(("192.0.2.2", 8080), Handler).serve_forever()
PYHTTP
ip netns exec "$origin" python3 "$dir/origin.py" "$dir" >"$dir/http.log" 2>&1 &
http_pid=$!
export AVELIX_ENV_FILE="$dir/env" AVELIX_POLICY_FILE="$dir/policy" AVELIX_PORT_SNAPSHOT="$dir/snapshot"
export REAL_TC="$(command -v tc)" REAL_BPF="$(command -v bpftool)" TEST_STATE="$dir/state"
cat >"$dir/bin/tc" <<'WRAPPER'
#!/bin/bash
if [[ "$1 $2" == 'filter replace' && "$*" == *'_candidate/tc_egress_track'* ]]; then
    if [[ ${TEST_FAILURE:-} == tc ]]; then exit 91; fi
    if [[ ${TEST_FAILURE:-} == interrupted ]]; then kill -KILL "$PPID"; exit 92; fi
fi
exec "$REAL_TC" "$@"
WRAPPER
cat >"$dir/bin/bpftool" <<'WRAPPER'
#!/bin/bash
if [[ ${TEST_FAILURE:-} == policy && "$1 $2" == 'map update' ]]; then exit 93; fi
exec "$REAL_BPF" "$@"
WRAPPER
chmod +x "$dir/bin/"*
export PATH="$dir/bin:$PATH" BPFTOOL="$dir/bin/bpftool"
activate() {
    nsenter --net="/run/netns/$client" python3 "$dir/bundle/activate-shield.py" "$1" shield --state "$TEST_STATE" --pins "$pins/live"
}
transfer() {
    ip netns exec "$client" curl -fsS --noproxy '*' --max-time 10 http://192.0.2.2:8080/file | cmp - "$dir/file"
}
activate install
activate check
# Legacy installations have pinned hooks but no release record.
mv "$TEST_STATE/active-hooks.json" "$dir/legacy-record"
activate install
activate check >"$dir/expected"
activate repair
activate check | cmp - "$dir/expected"
transfer
for failure in build policy tc interrupted; do
    rm -f -- "$dir/transfer-started" "$dir/continue-transfer"
    ip netns exec "$client" curl -fsS --noproxy '*' --max-time 45 http://192.0.2.2:8080/held -o "$dir/received" &
    download_pid=$!
    for _ in {1..100}; do
        [[ -e "$dir/transfer-started" ]] && break
        sleep .05
    done
    test -f "$dir/transfer-started"
    export TEST_FAILURE=$failure
    if [[ $failure == build ]]; then export CLANG=false; fi
    if activate install >"$dir/error" 2>&1; then cat "$dir/error"; exit 1; fi
    unset CLANG TEST_FAILURE
    for _ in {1..100}; do
        if [[ ! -e "$TEST_STATE/activation-pending.json" ]]; then break; fi
        sleep .1
    done
    activate check | cmp - "$dir/expected"
    touch "$dir/continue-transfer"
    wait "$download_pid"
    cmp "$dir/file" "$dir/received"
    transfer
    echo "$failure: previous release, kernel IDs, and file transfer verified"
done
activate install >"$dir/first" & first=$!
activate install >"$dir/second" & second=$!
wait "$first"
wait "$second"
activate check
transfer
echo "concurrent installations verified"
