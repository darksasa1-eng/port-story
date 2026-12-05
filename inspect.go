package portstory

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Process struct {
	PID        int    `json:"pid"`
	Name       string `json:"name"`
	Executable string `json:"executable,omitempty"`
}
type Owner struct {
	Process
	Parents              []Process `json:"parents"`
	ParentChainTruncated bool      `json:"parent_chain_truncated"`
}
type Socket struct {
	Protocol string  `json:"protocol"`
	Address  string  `json:"address"`
	Port     uint16  `json:"port"`
	State    string  `json:"state"`
	UID      uint64  `json:"uid"`
	Inode    string  `json:"inode"`
	Owners   []Owner `json:"owners"`
}
type Report struct {
	Version   int      `json:"version"`
	Port      uint16   `json:"port"`
	Namespace string   `json:"namespace"`
	Sockets   []Socket `json:"sockets"`
	Warnings  []string `json:"warnings"`
}
type Options struct {
	ProcRoot     string
	ParentDepth  int
	MaxProcesses int
}
type proc struct {
	Process
	parent int
}

func decodeAddress(value string, ipv6 bool) (string, uint16, error) {
	parts := strings.Split(value, ":")
	if len(parts) != 2 {
		return "", 0, errors.New("invalid address")
	}
	size := 8
	if ipv6 {
		size = 32
	}
	if len(parts[0]) != size || len(parts[1]) != 4 {
		return "", 0, errors.New("invalid address width")
	}
	raw, err := hex.DecodeString(parts[0])
	if err != nil {
		return "", 0, err
	}
	for index := 0; index < len(raw); index += 4 {
		number := binary.NativeEndian.Uint32(raw[index : index+4])
		binary.BigEndian.PutUint32(raw[index:index+4], number)
	}
	port, err := strconv.ParseUint(parts[1], 16, 16)
	if err != nil {
		return "", 0, err
	}
	return net.IP(raw).String(), uint16(port), nil
}
func parseTable(text, protocol string, port uint16) ([]Socket, error) {
	result := []Socket{}
	scanner := bufio.NewScanner(strings.NewReader(text))
	scanner.Buffer(make([]byte, 4096), 1048576)
	first := true
	for scanner.Scan() {
		if first {
			first = false
			continue
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			return nil, errors.New("malformed proc socket row")
		}
		state := fields[3]
		if strings.HasPrefix(protocol, "tcp") && state != "0A" {
			continue
		}
		address, localPort, err := decodeAddress(fields[1], strings.HasSuffix(protocol, "6"))
		if err != nil {
			return nil, err
		}
		if localPort != port {
			continue
		}
		uid, err := strconv.ParseUint(fields[7], 10, 64)
		if err != nil {
			return nil, errors.New("invalid socket uid")
		}
		if _, err := strconv.ParseUint(fields[9], 10, 64); err != nil {
			return nil, errors.New("invalid socket inode")
		}
		label := "bound"
		if strings.HasPrefix(protocol, "tcp") {
			label = "listen"
		}
		result = append(result, Socket{Protocol: protocol, Address: address, Port: localPort, State: label, UID: uid, Inode: fields[9], Owners: []Owner{}})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return result, nil
}
func readProcess(root string, pid int) (proc, error) {
	raw, err := readBounded(filepath.Join(root, strconv.Itoa(pid), "stat"), 1048576)
	if err != nil {
		return proc{}, err
	}
	text := string(raw)
	start, end := strings.IndexByte(text, '('), strings.LastIndexByte(text, ')')
	if start < 1 || end < start || end+1 >= len(text) {
		return proc{}, errors.New("malformed process stat")
	}
	id, err := strconv.Atoi(strings.TrimSpace(text[:start]))
	if err != nil || id != pid {
		return proc{}, errors.New("pid mismatch")
	}
	fields := strings.Fields(text[end+1:])
	if len(fields) < 2 {
		return proc{}, errors.New("missing parent pid")
	}
	parent, err := strconv.Atoi(fields[1])
	if err != nil || parent < 0 {
		return proc{}, errors.New("invalid parent pid")
	}
	exe, _ := os.Readlink(filepath.Join(root, strconv.Itoa(pid), "exe"))
	return proc{Process: Process{PID: pid, Name: text[start+1 : end], Executable: exe}, parent: parent}, nil
}
func chain(root string, value proc, depth int) Owner {
	owner := Owner{Process: value.Process, Parents: []Process{}}
	seen := map[int]bool{value.PID: true}
	parent := value.parent
	for parent > 0 {
		if len(owner.Parents) >= depth || seen[parent] {
			owner.ParentChainTruncated = true
			break
		}
		seen[parent] = true
		next, err := readProcess(root, parent)
		if err != nil {
			owner.ParentChainTruncated = true
			break
		}
		owner.Parents = append(owner.Parents, next.Process)
		parent = next.parent
	}
	return owner
}

func Inspect(port uint16, options Options) (Report, error) {
	if port == 0 {
		return Report{}, errors.New("port must be 1..65535")
	}
	root := options.ProcRoot
	if root == "" {
		if runtime.GOOS != "linux" {
			return Report{}, errors.New("live inspection currently supports Linux only")
		}
		root = "/proc"
	}
	depth := options.ParentDepth
	if depth == 0 {
		depth = 8
	}
	if depth < 1 || depth > 32 {
		return Report{}, errors.New("parent depth must be 1..32")
	}
	maximum := options.MaxProcesses
	if maximum == 0 {
		maximum = 100000
	}
	if maximum < 1 || maximum > 1000000 {
		return Report{}, errors.New("max processes must be 1..1000000")
	}
	report := Report{Version: 1, Port: port, Namespace: "current network and process namespace", Sockets: []Socket{}, Warnings: []string{}}
	available := 0
	for _, protocol := range []string{"tcp", "tcp6", "udp", "udp6"} {
		body, err := readBounded(filepath.Join(root, "net", protocol), 33554432)
		if err != nil {
			report.Warnings = append(report.Warnings, protocol+" table unavailable")
			continue
		}
		rows, err := parseTable(string(body), protocol, port)
		if err != nil {
			return Report{}, fmt.Errorf("%s table: %w", protocol, err)
		}
		report.Sockets = append(report.Sockets, rows...)
		available++
	}
	if available == 0 {
		return Report{}, errors.New("no readable proc socket tables")
	}
	if len(report.Sockets) == 0 {
		return report, nil
	}
	inodes := map[string][]int{}
	for index, socket := range report.Sockets {
		if socket.Inode != "0" {
			inodes[socket.Inode] = append(inodes[socket.Inode], index)
		}
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return Report{}, errors.New("cannot enumerate proc processes")
	}
	processes := 0
	incomplete := false
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 || !entry.IsDir() {
			continue
		}
		processes++
		if processes > maximum {
			report.Warnings = append(report.Warnings, "process scan limit reached")
			incomplete = true
			break
		}
		directory, err := os.Open(filepath.Join(root, entry.Name(), "fd"))
		if err != nil {
			incomplete = true
			continue
		}
		fds, err := directory.ReadDir(65537)
		directory.Close()
		if errors.Is(err, io.EOF) {
			err = nil
		}
		if len(fds) > 65536 {
			fds = fds[:65536]
			incomplete = true
		}
		if err != nil {
			incomplete = true
			continue
		}
		owned := map[int]bool{}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(root, entry.Name(), "fd", fd.Name()))
			if err != nil {
				continue
			}
			if !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
				continue
			}
			for _, index := range inodes[strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")] {
				owned[index] = true
			}
		}
		if len(owned) == 0 {
			continue
		}
		value, err := readProcess(root, pid)
		if err != nil {
			incomplete = true
			continue
		}
		owner := chain(root, value, depth)
		for index := range owned {
			report.Sockets[index].Owners = append(report.Sockets[index].Owners, owner)
		}
	}
	if incomplete {
		report.Warnings = append(report.Warnings, "owner visibility is incomplete: processes may exit or permissions may hide descriptors")
	}
	missingOwner := false
	for index := range report.Sockets {
		sort.Slice(report.Sockets[index].Owners, func(a, b int) bool { return report.Sockets[index].Owners[a].PID < report.Sockets[index].Owners[b].PID })
		if len(report.Sockets[index].Owners) == 0 {
			missingOwner = true
		}
	}
	if missingOwner {
		report.Warnings = append(report.Warnings, "at least one bound socket has no visible owner")
	}
	sort.Slice(report.Sockets, func(a, b int) bool {
		left, right := report.Sockets[a], report.Sockets[b]
		if left.Protocol != right.Protocol {
			return left.Protocol < right.Protocol
		}
		if left.Address != right.Address {
			return left.Address < right.Address
		}
		return left.Inode < right.Inode
	})
	return report, nil
}

func Watch(port uint16, options Options, interval time.Duration, done <-chan struct{}, emit func(Report) error) error {
	if interval < 100*time.Millisecond || interval > time.Hour {
		return errors.New("watch interval must be 100ms..1h")
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return nil
		default:
		}
		report, err := Inspect(port, options)
		if err != nil {
			return err
		}
		if err := emit(report); err != nil {
			return err
		}
		select {
		case <-done:
			return nil
		case <-ticker.C:
		}
	}
}

func readBounded(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("proc input exceeds read limit")
	}
	return data, nil
}
