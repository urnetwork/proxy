// Pins the local suite's output-filter status and binary-text contracts, and
// its run of the linux netns tests (test-netns.sh).
package proxy

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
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
