package nmapx

import (
	"bufio"
	"cmp"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// TopPorts returns the n most frequent ports of proto in an nmap-services
// file, most frequent first. A file with fewer than n is an error, so that a
// truncated file cannot silently shrink a scan.
func TopPorts(servicesFile, proto string, n int) ([]int, error) {
	f, err := os.Open(servicesFile)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	type entry struct {
		port      int
		frequency float64
	}
	var entries []entry
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		line, _, _ := strings.Cut(lines.Text(), "#")
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		number, p, ok := strings.Cut(fields[1], "/")
		port, err := strconv.Atoi(number)
		if !ok || p != proto || err != nil || port < 1 || port > 65535 {
			continue
		}
		frequency, err := strconv.ParseFloat(fields[2], 64)
		if err != nil {
			continue
		}
		entries = append(entries, entry{port, frequency})
	}
	if err := lines.Err(); err != nil {
		return nil, err
	}
	if n < 1 || n > len(entries) {
		return nil, fmt.Errorf("%s: wanted %d %s ports, file has %d", servicesFile, n, proto, len(entries))
	}
	slices.SortFunc(entries, func(a, b entry) int {
		return cmp.Or(cmp.Compare(b.frequency, a.frequency), cmp.Compare(a.port, b.port))
	})
	ports := make([]int, n)
	for i := range ports {
		ports[i] = entries[i].port
	}
	return ports, nil
}

// FindServicesFile looks for nmap-services where nmapBin would: NMAPDIR, next
// to the binary, its share directory, then the usual system directories.
func FindServicesFile(nmapBin string) (string, error) {
	var dirs []string
	if dir := os.Getenv("NMAPDIR"); dir != "" {
		dirs = append(dirs, dir)
	}
	if path, err := exec.LookPath(nmapBin); err == nil {
		if real, err := filepath.EvalSymlinks(path); err == nil {
			dir := filepath.Dir(real)
			dirs = append(dirs, dir, filepath.Join(dir, "..", "share", "nmap"))
		}
	}
	dirs = append(dirs, "/usr/share/nmap", "/usr/local/share/nmap", "/opt/homebrew/share/nmap")
	for _, dir := range dirs {
		file := filepath.Join(dir, "nmap-services")
		if info, err := os.Stat(file); err == nil && info.Mode().IsRegular() {
			return file, nil
		}
	}
	return "", fmt.Errorf("nmap-services not found for %s", nmapBin)
}
