// Pins the local suite's output-filter status and binary-text contracts, and
// its run of the linux netns tests (test-netns.sh).
package proxy

import (
	"bytes"
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The live test pipeline snapshots both zsh statuses before selecting the
// downstream failure ahead of a secondary upstream SIGPIPE.
func TestTestScriptPreservesPipelineFailures(t *testing.T) {
	contentBytes, err := os.ReadFile("test.sh")
	if err != nil {
		t.Fatal(err)
	}
	content := string(contentBytes)
	for _, signature := range []string{
		"| grep --binary-files=text --line-buffered",
		`pipeline_status=("${pipestatus[@]}")`,
		`test_pipeline_status "${pipeline_status[1]}" "${pipeline_status[2]}" || exit $?`,
	} {
		if count := strings.Count(content, signature); count != 1 {
			t.Errorf("%q count = %d; want 1", signature, count)
		}
	}
}

// The top-level runner enters and verifies the workspace-wide gate before its
// package discovery can build or execute test code.
func TestTestScriptAcquiresNetworkSuiteGate(t *testing.T) {
	contentBytes, err := os.ReadFile("test.sh")
	if err != nil {
		t.Fatal(err)
	}
	content := string(contentBytes)
	gateIndex := strings.Index(content, `exec "$network_test_gate" run-all run-all-proxy`)
	verifyIndex := strings.Index(content, `"$network_test_gate" --verify-held run-all`)
	discoveryIndex := strings.Index(content, "for d in `find .")
	if gateIndex < 0 || verifyIndex < 0 || discoveryIndex < 0 {
		t.Fatalf("gate/discovery locations = %d/%d/%d; want all present", gateIndex, verifyIndex, discoveryIndex)
	}
	if gateIndex >= discoveryIndex || verifyIndex >= discoveryIndex {
		t.Fatal("proxy package discovery precedes network-suite gate ownership")
	}
}

// After the package tests, test.sh runs the linux tests that change iptables
// in a disposable container (test-netns.sh), so each test.sh pass, the build's
// test stage included, runs them.
func TestTestScriptRunsTheNetnsTestsAfterThePackageTests(t *testing.T) {
	contentBytes, err := os.ReadFile("test.sh")
	if err != nil {
		t.Fatal(err)
	}
	content := string(contentBytes)
	netnsCall := `"$proxy_dir/test-netns.sh" || exit $?`
	if count := strings.Count(content, netnsCall); count != 1 {
		t.Fatalf("%q count = %d; want 1", netnsCall, count)
	}
	discoveryIndex := strings.Index(content, "for d in `find .")
	loopEndIndex := strings.Index(content[max(discoveryIndex, 0):], "\ndone\n")
	if discoveryIndex < 0 || loopEndIndex < 0 {
		t.Fatalf("package test loop at %d, its end at %d; want both", discoveryIndex, loopEndIndex)
	}
	if strings.Index(content, netnsCall) < discoveryIndex+loopEndIndex {
		t.Fatal("the netns tests run before the package tests finish")
	}
}

// Every test that skips without PROXY_DNAT_TEST is a test test-netns.sh runs
// and requires to pass, and the script sets the variable in a container with
// NET_ADMIN: a new iptables test cannot be added without running, and a
// renamed one cannot pass as skipped.
func TestNetnsScriptRunsEveryDnatTest(t *testing.T) {
	fileSet := token.NewFileSet()
	testFiles, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	dnatTests := []string{}
	for _, testFile := range testFiles {
		file, err := parser.ParseFile(fileSet, testFile, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			funcDecl, ok := decl.(*ast.FuncDecl)
			if !ok || funcDecl.Body == nil || !strings.HasPrefix(funcDecl.Name.Name, "Test") {
				continue
			}
			readsDnatTest := false
			ast.Inspect(funcDecl.Body, func(node ast.Node) bool {
				if lit, ok := node.(*ast.BasicLit); ok && lit.Kind == token.STRING && lit.Value == `"PROXY_DNAT_TEST"` {
					readsDnatTest = true
				}
				return !readsDnatTest
			})
			if readsDnatTest {
				dnatTests = append(dnatTests, funcDecl.Name.Name)
			}
		}
	}
	if len(dnatTests) == 0 {
		t.Fatal("no test reads PROXY_DNAT_TEST")
	}

	scriptBytes, err := os.ReadFile("test-netns.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := string(scriptBytes)
	netnsTests := []string{}
	for _, line := range strings.Split(script, "\n") {
		if list, ok := strings.CutPrefix(line, "netns_tests=("); ok {
			netnsTests = strings.Fields(strings.TrimSuffix(list, ")"))
		}
	}
	slices.Sort(dnatTests)
	slices.Sort(netnsTests)
	if !slices.Equal(dnatTests, netnsTests) {
		t.Errorf("test-netns.sh runs %v; the tests that read PROXY_DNAT_TEST are %v", netnsTests, dnatTests)
	}
	for _, signature := range []string{
		"--cap-add NET_ADMIN -e PROXY_DNAT_TEST=1",
		`grep -qx -- "--- PASS: $netns_test ([0-9.]*s)" "$netns_log"`,
		`netns_status=("${pipestatus[@]}")`,
	} {
		if count := strings.Count(script, signature); count != 1 {
			t.Errorf("%q count = %d; want 1", signature, count)
		}
	}
}

// Without a docker that answers, test-netns.sh fails at once with exactly one
// line that says why, and never waits on docker for good: with no docker on
// the PATH, with a docker that cannot reach its server (an empty platform
// line, then the error, as docker prints them), and with a docker whose
// server never answers, which ends at the script's docker_wait (20 s).
func TestNetnsScriptFailsFastWithoutDocker(t *testing.T) {
	zsh, err := exec.LookPath("zsh")
	if err != nil {
		t.Skip("test-netns.sh is a zsh script, and this host has no zsh")
	}
	script, err := filepath.Abs("test-netns.sh")
	if err != nil {
		t.Fatal(err)
	}
	needs := "TestAssociateBehindDnatLinux needs docker to run in a disposable network namespace"
	unreachable := "failed to connect to the docker API at unix:///var/run/docker.sock; check if the path is correct and if the daemon is running: dial unix /var/run/docker.sock: connect: no such file or directory"
	for _, test := range []struct {
		name string
		// the docker on the PATH, a shell script; none if empty
		docker string
		want   string
		within time.Duration
	}{
		{"no docker on the PATH", "", "test-netns: no docker on PATH; " + needs, 10 * time.Second},
		{"a docker server that is not running", "#!/bin/sh\necho\necho '" + unreachable + "' >&2\nexit 1\n", "test-netns: the docker server is not reachable (" + unreachable + "); " + needs, 10 * time.Second},
		{"a docker server that never answers", "#!/bin/sh\nexec sleep 300\n", "test-netns: the docker server did not answer within 20s (is docker running?); " + needs, 40 * time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			bin := filepath.Join(home, "bin")
			if err := os.Mkdir(bin, 0o755); err != nil {
				t.Fatal(err)
			}
			// with no docker, only the empty bin: a host's own docker is never found
			path := bin
			if test.docker != "" {
				if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(test.docker), 0o755); err != nil {
					t.Fatal(err)
				}
				path += string(os.PathListSeparator) + "/usr/bin" + string(os.PathListSeparator) + "/bin"
			}
			ctx, cancel := context.WithTimeout(context.Background(), test.within+30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, zsh, script)
			cmd.Env = []string{"PATH=" + path, "HOME=" + home, "TMPDIR=" + home}
			cmd.WaitDelay = 5 * time.Second
			stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
			cmd.Stdout, cmd.Stderr = stdout, stderr
			start := time.Now()
			err := cmd.Run()
			elapsed := time.Since(start)
			if ctx.Err() != nil {
				t.Fatalf("test-netns.sh still waited on docker after %s; stderr %q", elapsed.Round(time.Second), stderr.String())
			}
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
				t.Errorf("test-netns.sh ended with %v; want exit status 1", err)
			}
			if elapsed > test.within {
				t.Errorf("test-netns.sh failed after %s; want within %s", elapsed.Round(time.Second), test.within)
			}
			if stderr.String() != test.want+"\n" {
				t.Errorf("test-netns.sh wrote %q; want the one line %q", stderr.String(), test.want)
			}
			if stdout.Len() != 0 {
				t.Errorf("test-netns.sh wrote %q to stdout; want nothing", stdout.String())
			}
		})
	}
}
