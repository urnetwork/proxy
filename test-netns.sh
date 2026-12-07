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

if ! command -v docker >/dev/null 2>&1; then
    echo "test-netns: docker is required to run ${netns_tests[*]} in a disposable network namespace" >&2
    exit 1
fi
docker_platform=$(docker version --format '{{.Server.Os}}/{{.Server.Arch}}' 2>&1)
if [[ $? != 0 ]]; then
    echo "test-netns: the docker server is not reachable: $docker_platform" >&2
    exit 1
fi
case "$docker_platform" in
    linux/amd64|linux/arm64) ;;
    *)
        echo "test-netns: unsupported docker server platform: $docker_platform" >&2
        exit 1
        ;;
esac

netns_dir=$(mktemp -d "${TMPDIR:-/tmp}/proxy-netns.XXXXXX") || exit $?
trap 'rm -rf "$netns_dir"' EXIT
netns_binary="$netns_dir/proxy-netns.test"
netns_log="$netns_dir/run.log"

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
