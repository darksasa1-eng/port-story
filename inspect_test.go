package portstory

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const header = "  sl local_address rem_address st tx_queue rx tr tm retr uid timeout inode\n"

func row(address, state, inode string) string {
	return " 0: " + address + " 00000000:0000 " + state + " 00000000:00000000 00:00000000 00000000 1000 0 " + inode + "\n"
}
func fixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "net"), 0700)
	for _, name := range []string{"tcp", "tcp6", "udp", "udp6"} {
		os.WriteFile(filepath.Join(root, "net", name), []byte(header), 0600)
	}
	return root
}
func process(t *testing.T, root string, pid, parent int, name, inode string) {
	t.Helper()
	dir := filepath.Join(root, fmt.Sprint(pid))
	os.MkdirAll(filepath.Join(dir, "fd"), 0700)
	os.WriteFile(filepath.Join(dir, "stat"), []byte(fmt.Sprintf("%d (%s) S %d 0 0 0", pid, name, parent)), 0600)
	if err := os.Symlink("/synthetic/bin/worker", filepath.Join(dir, "exe")); err != nil {
		t.Fatal(err)
	}
	if inode != "" {
		os.Symlink("socket:["+inode+"]", filepath.Join(dir, "fd", "3"))
		os.Symlink("socket:["+inode+"]", filepath.Join(dir, "fd", "4"))
	}
}
func TestAddressDecoder(t *testing.T) {
	for _, test := range []struct {
		input string
		ipv6  bool
		want  string
		port  uint16
	}{{"0100007F:1F90", false, "127.0.0.1", 8080}, {"00000000:0050", false, "0.0.0.0", 80}, {"00000000000000000000000001000000:01BB", true, "::1", 443}} {
		address, port, err := decodeAddress(test.input, test.ipv6)
		if err != nil || address != test.want || port != test.port {
			t.Fatalf("%s %d %v", address, port, err)
		}
	}
	for _, bad := range []string{"bad", "00:00", "XXXXXXXX:0001", "0100007F:zzzz", "0100007F:10000"} {
		if _, _, err := decodeAddress(bad, false); err == nil {
			t.Fatal("accepted", bad)
		}
	}
}
func TestSocketTableFiltering(t *testing.T) {
	body := header + row("0100007F:1F90", "01", "1") + row("00000000:1F90", "0A", "2") + row("00000000:0050", "0A", "3")
	rows, err := parseTable(body, "tcp", 8080)
	if err != nil || len(rows) != 1 || rows[0].Inode != "2" {
		t.Fatal(rows, err)
	}
	rows, err = parseTable(header+row("00000000:1F90", "07", "4"), "udp", 8080)
	if err != nil || len(rows) != 1 || rows[0].State != "bound" {
		t.Fatal(rows, err)
	}
}
func TestMalformedTables(t *testing.T) {
	for _, body := range []string{header + "short\n", header + row("zzzzzzzz:1F90", "0A", "1"), header + strings.Replace(row("00000000:1F90", "0A", "1"), "1000", "uid", 1), header + row("00000000:1F90", "0A", "bad"), header + strings.Repeat("x", 1048577)} {
		if _, err := parseTable(body, "tcp", 8080); err == nil {
			t.Fatal("accepted malformed table")
		}
	}
}
func TestOwnersAndParentChain(t *testing.T) {
	root := fixture(t)
	os.WriteFile(filepath.Join(root, "net", "tcp"), []byte(header+row("00000000:1F90", "0A", "42")), 0600)
	process(t, root, 10, 1, "worker (main)", "42")
	process(t, root, 1, 0, "init", "")
	report, err := Inspect(8080, Options{ProcRoot: root})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Sockets) != 1 || len(report.Sockets[0].Owners) != 1 {
		t.Fatal(report)
	}
	owner := report.Sockets[0].Owners[0]
	if owner.Name != "worker (main)" || owner.Executable != "/synthetic/bin/worker" || len(owner.Parents) != 1 || owner.ParentChainTruncated {
		t.Fatal(owner)
	}
}
func TestMissingOwnerAndUnavailableTable(t *testing.T) {
	root := fixture(t)
	os.Remove(filepath.Join(root, "net", "tcp6"))
	os.WriteFile(filepath.Join(root, "net", "tcp"), []byte(header+row("00000000:1F90", "0A", "42")), 0600)
	report, err := Inspect(8080, Options{ProcRoot: root})
	if err != nil || len(report.Warnings) < 2 {
		t.Fatal(report, err)
	}
}
func TestParentCycleAndDepth(t *testing.T) {
	root := fixture(t)
	process(t, root, 10, 20, "a", "")
	process(t, root, 20, 10, "b", "")
	value, err := readProcess(root, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, depth := range []int{1, 8} {
		owner := chain(root, value, depth)
		if !owner.ParentChainTruncated || len(owner.Parents) != 1 {
			t.Fatal(owner)
		}
	}
	os.Remove(filepath.Join(root, "20", "stat"))
	if !chain(root, value, 8).ParentChainTruncated {
		t.Fatal("missing parent not marked")
	}
}
func TestMalformedProcess(t *testing.T) {
	root := fixture(t)
	os.Mkdir(filepath.Join(root, "10"), 0700)
	for _, body := range []string{"bad", "10 (x)", "11 (x) S 1", "10 (x) S -1", "10 (x) S bad", "10 (x)"} {
		os.WriteFile(filepath.Join(root, "10", "stat"), []byte(body), 0600)
		if _, err := readProcess(root, 10); err == nil {
			t.Fatal("accepted", body)
		}
	}
}
func TestProcessScanLimit(t *testing.T) {
	root := fixture(t)
	os.WriteFile(filepath.Join(root, "net", "tcp"), []byte(header+row("00000000:1F90", "0A", "42")), 0600)
	process(t, root, 10, 0, "a", "")
	process(t, root, 20, 0, "b", "42")
	report, err := Inspect(8080, Options{ProcRoot: root, MaxProcesses: 1})
	if err != nil || !strings.Contains(strings.Join(report.Warnings, " "), "scan limit") {
		t.Fatal(report, err)
	}
}
func TestOptionsAndMissingProc(t *testing.T) {
	for _, options := range []Options{{ParentDepth: -1}, {ParentDepth: 33}, {MaxProcesses: -1}, {MaxProcesses: 1000001}, {ProcRoot: t.TempDir()}} {
		if _, err := Inspect(8080, options); err == nil {
			t.Fatal("accepted invalid options")
		}
	}
	if _, err := Inspect(0, Options{}); err == nil {
		t.Fatal("port zero")
	}
}
func TestNoMatchingSocket(t *testing.T) {
	report, err := Inspect(8080, Options{ProcRoot: fixture(t)})
	if err != nil || len(report.Sockets) != 0 || len(report.Warnings) != 0 {
		t.Fatal(report, err)
	}
}
func TestWatchCancellationAndErrors(t *testing.T) {
	root := fixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	err := Watch(8080, Options{ProcRoot: root}, 100*time.Millisecond, ctx.Done(), func(Report) error { calls++; cancel(); return nil })
	if err != nil || calls != 1 {
		t.Fatal(err, calls)
	}
	for _, interval := range []time.Duration{time.Millisecond, 2 * time.Hour} {
		if Watch(8080, Options{}, interval, ctx.Done(), func(Report) error { return nil }) == nil {
			t.Fatal("bad interval")
		}
	}
	if Watch(8080, Options{ProcRoot: root}, time.Second, make(chan struct{}), func(Report) error { return fmt.Errorf("output failed") }) == nil {
		t.Fatal("emit error ignored")
	}
}
func TestLiveListenerOwnership(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux proc required")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	report, err := Inspect(port, Options{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, socket := range report.Sockets {
		for _, owner := range socket.Owners {
			if owner.PID == os.Getpid() {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("did not find this process owning live listener")
	}
}
func TestBoundedRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	os.WriteFile(path, []byte("four"), 0600)
	if _, err := readBounded(path, 3); err == nil {
		t.Fatal("limit ignored")
	}
	if data, err := readBounded(path, 4); err != nil || string(data) != "four" {
		t.Fatal(err)
	}
}
func FuzzAddressDecoder(f *testing.F) {
	f.Add("0100007F:1F90", false)
	f.Add("bad", true)
	f.Fuzz(func(t *testing.T, input string, v6 bool) {
		if len(input) > 100 {
			t.Skip()
		}
		address, port, err := decodeAddress(input, v6)
		if err == nil && (net.ParseIP(address) == nil || port > 65535) {
			t.Fatal("invalid decode")
		}
	})
}
