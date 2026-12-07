#!/usr/bin/env zsh
# Runs the linux tests that change a network namespace's iptables, in a
# disposable container, never on the host. test.sh runs this after the
# package tests, so every test.sh pass runs them: the build's test stage
# (build/all/run.sh with BUILD_TEST) and the RUN-ALL protocol.
#
# The tests: TestAssociateBehindDnatLinux (socks5_associate_dnat_linux_test.go)
# puts a listener behind a per-port dnat, the way warp forwards a block's ports
# on a proxy host, and checks that a SOCKS5 UDP ASSOCIATE reply names the
# address and port the client reached. It is the one test of the dnat in front
# of production's docker bridge addresses, and a darwin host cannot run it.
#
# How:
# - the package's test binary is built for the docker server's linux
#   architecture, without the race detector (a cross build has no cgo);
# - it runs as root in an alpine container with NET_ADMIN, which adds iptables
#   first. The binary arrives on stdin, so no host path is shared;
# - every test named in netns_tests must report PASS. A skip, a missing test
#   or no test run at all fails, so a renamed test or a lost environment
#   variable cannot pass quietly.
#
# Needs docker, which the build requires anyway.

proxy_dir=${0:A:h}
cd "$proxy_dir" || exit $?

# Each test reads PROXY_DNAT_TEST and skips without it; test_script_test.go
# keeps this list and those tests the same.
netns_tests=(TestAssociateBehindDnatLinux)
netns_image=alpine:3.24

# Docker comes first, and each way it can be missing fails at once with one
# line that says which: no docker on the PATH, a docker server that is not
# running or refuses, or one that does not answer within docker_wait seconds
# (a docker that cannot reach its server can wait on it for good, and the
# test would hang instead of failing).
docker_wait=20
netns_needs="${netns_tests[*]} needs docker to run in a disposable network namespace"
if ! command -v docker >/dev/null 2>&1; then
    echo "test-netns: no docker on PATH; $netns_needs" >&2
    exit 1
fi

netns_dir=$(mktemp -d "${TMPDIR:-/tmp}/proxy-netns.XXXXXX") || exit $?
trap 'rm -rf "$netns_dir"' EXIT
netns_binary="$netns_dir/proxy-netns.test"
netns_log="$netns_dir/run.log"

# the wait is read from the clock, so a loaded host's slow polls cannot stretch it
typeset -F SECONDS
docker version --format '{{.Server.Os}}/{{.Server.Arch}}' >"$netns_dir/docker.out" 2>"$netns_dir/docker.err" </dev/null &
docker_probe=$!
docker_start=$SECONDS
while kill -0 $docker_probe 2>/dev/null; do
    if (( SECONDS - docker_start >= docker_wait )); then
        kill $docker_probe 2>/dev/null
        echo "test-netns: the docker server did not answer within ${docker_wait}s (is docker running?); $netns_needs" >&2
        exit 1
    fi
    sleep 0.1
done
wait $docker_probe
docker_status=$?
# docker prints an empty platform line, then its error: each one's last line
# that says anything
docker_out=(${(f)"$(<"$netns_dir/docker.out")"})
docker_err=(${(f)"$(<"$netns_dir/docker.err")"})
docker_platform=${docker_out[-1]}
if [[ $docker_status != 0 ]]; then
    echo "test-netns: the docker server is not reachable (${docker_err[-1]:-docker version exited with status $docker_status}); $netns_needs" >&2
    exit 1
fi
case "$docker_platform" in
    linux/amd64|linux/arm64) ;;
    *)
        echo "test-netns: unsupported docker server platform: $docker_platform" >&2
        exit 1
        ;;
esac

if ! CGO_ENABLED=0 GOOS=linux GOARCH=${docker_platform#linux/} go test -c -o "$netns_binary" .; then
    echo "test-netns: the linux test binary did not build" >&2
    exit 1
fi

netns_run="^(${(j:|:)netns_tests})\$"
# apk retries a failed package fetch, as the build's other package fetches do
docker run --rm -i --cap-add NET_ADMIN -e PROXY_DNAT_TEST=1 "$netns_image" sh -c '
    cat >/tmp/proxy-netns.test && chmod 755 /tmp/proxy-netns.test || exit 125
    for attempt in 1 2 3; do
        apk add --no-cache -q iptables >/dev/null && break
        sleep 5
    done
    command -v iptables >/dev/null || { echo "test-netns: iptables did not install" >&2; exit 125; }
    exec /tmp/proxy-netns.test -test.run "$1" -test.v -test.count=1
' sh "$netns_run" <"$netns_binary" 2>&1 | tee "$netns_log"
netns_status=("${pipestatus[@]}")
if [[ "${netns_status[2]}" != 0 ]]; then
    echo "test-netns: the output log failed with status ${netns_status[2]}" >&2
    exit "${netns_status[2]}"
fi
if [[ "${netns_status[1]}" != 0 ]]; then
    echo "test-netns: the linux netns tests failed with status ${netns_status[1]}" >&2
    exit "${netns_status[1]}"
fi
for netns_test in $netns_tests; do
    if ! grep -qx -- "--- PASS: $netns_test ([0-9.]*s)" "$netns_log"; then
        echo "test-netns: $netns_test did not pass (skipped, missing or not run)" >&2
        exit 1
    fi
done
echo "test-netns: ${netns_tests[*]} passed in a disposable $docker_platform network namespace"
