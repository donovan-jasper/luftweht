package config

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/donovan-jasper/luftweht/internal/models"
)

// Config holds all configuration for the scanner
type Config struct {
	// Input
	Subnets    []string
	TargetFile string

	// Output
	DBPath  string
	Verbose bool

	// Timing
	Timing string // T0-T5

	// Concurrency
	MinWorkers        int
	MaxWorkers        int
	TargetUtilization float64

	// Scan options
	TCPChunks     int
	TCPPorts      string
	SkipUDP       bool
	SkipService   bool
	SkipDiscovery bool // Skip ping sweep, go straight to port scanning (for firewall-heavy networks)

	// Resume
	Resume       bool
	ForceRestart bool
}

// DefaultConfig returns a configuration with sensible defaults
func DefaultConfig() *Config {
	return &Config{
		DBPath:            "scan_results.db",
		Timing:            "T3",
		MinWorkers:        1,
		MaxWorkers:        4,
		TargetUtilization: 0.80,
		TCPChunks:         7,
		TCPPorts:          "1-65535",
		SkipUDP:           true,
		SkipService:       false,
		Resume:            true,
		ForceRestart:      false,
	}
}

// DetectMaxWorkers determines the maximum number of concurrent workers
// based on system resources
func DetectMaxWorkers() int {
	// Factor 1: File descriptor limit
	fdLimit := getFileDescriptorLimit()
	// nmap uses roughly 5-10 FDs per scan
	fdBased := fdLimit / 10

	// Factor 2: Available memory
	// Estimate ~50MB per nmap process
	memBased := getAvailableMemoryMB() / 50

	// Factor 3: CPU cores (less important for I/O bound work)
	cpuBased := runtime.NumCPU() * 10

	// Take the minimum of all constraints
	maxPossible := min(fdBased, memBased, cpuBased)

	// Hard cap at 100 to be safe
	if maxPossible > 100 {
		maxPossible = 100
	}

	// Floor at 5
	if maxPossible < 5 {
		maxPossible = 5
	}

	return maxPossible
}

// getFileDescriptorLimit returns the soft limit on open file descriptors
func getFileDescriptorLimit() int {
	var rLimit syscall.Rlimit
	err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rLimit)
	if err != nil {
		return 256 // Conservative default
	}
	return int(rLimit.Cur)
}

// getAvailableMemoryMB returns available system memory in MB
func getAvailableMemoryMB() int {
	// This is platform-specific, using a conservative estimate
	// On macOS/Linux, we could parse /proc/meminfo or use sysctl

	// For now, use a heuristic based on total system memory
	// Most systems have at least 4GB, assume we can use 25% for scanning
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	// Use 25% of system memory as our budget
	// This is a rough estimate - m.Sys gives us Go's view of memory
	totalMB := int(m.Sys / 1024 / 1024)
	if totalMB < 1000 {
		totalMB = 4000 // Assume at least 4GB
	}

	return totalMB / 4
}

// Validate checks the configuration for errors
func (c *Config) Validate() error {
	if len(c.Subnets) == 0 && c.TargetFile == "" {
		return fmt.Errorf("no targets specified: provide subnets as arguments or use --file")
	}

	if c.TargetFile != "" {
		if _, err := os.Stat(c.TargetFile); os.IsNotExist(err) {
			return fmt.Errorf("target file not found: %s", c.TargetFile)
		}
	}

	validTimings := map[string]bool{
		"T0": true, "T1": true, "T2": true,
		"T3": true, "T4": true, "T5": true,
	}
	if !validTimings[c.Timing] {
		return fmt.Errorf("invalid timing: %s (must be T0-T5)", c.Timing)
	}

	if c.MinWorkers < 1 {
		return fmt.Errorf("min workers must be at least 1")
	}

	if c.MaxWorkers > 0 && c.MaxWorkers < c.MinWorkers {
		return fmt.Errorf("max workers must be >= min workers")
	}

	if c.TCPChunks < 1 || c.TCPChunks > 65 {
		return fmt.Errorf("tcp-chunks must be between 1 and 65")
	}
	if c.MaxWorkers < 0 {
		return fmt.Errorf("max-workers must be nonnegative")
	}
	if _, err := c.TCPPortChunks(); err != nil {
		return err
	}

	return nil
}

// TCPPortChunks normalizes explicit ports/ranges and bounds each scan's work.
// Preserve historical default boundaries so existing databases can resume.
func (c *Config) TCPPortChunks() ([]models.PortChunk, error) {
	ports := c.TCPPorts
	if ports == "" {
		ports = "1-65535"
	}
	var ranges []models.PortChunk
	for _, part := range strings.Split(ports, ",") {
		bounds := strings.Split(strings.TrimSpace(part), "-")
		start, err := strconv.Atoi(bounds[0])
		if err != nil || len(bounds) > 2 {
			return nil, fmt.Errorf("invalid TCP port range: %q", part)
		}
		end := start
		if len(bounds) == 2 {
			end, err = strconv.Atoi(bounds[1])
		}
		if err != nil || start < 1 || end > 65535 || end < start {
			return nil, fmt.Errorf("invalid TCP port range: %q", part)
		}
		ranges = append(ranges, models.PortChunk{Start: start, End: end})
	}
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].Start < ranges[j].Start })
	var merged []models.PortChunk
	for _, chunk := range ranges {
		if len(merged) > 0 && chunk.Start <= merged[len(merged)-1].End+1 {
			if chunk.End > merged[len(merged)-1].End {
				merged[len(merged)-1].End = chunk.End
			}
		} else {
			merged = append(merged, chunk)
		}
	}
	if len(merged) == 1 && merged[0].Start == 1 && merged[0].End == 65535 && c.TCPChunks == 7 {
		return models.DefaultTCPChunks(), nil
	}
	total := 0
	for _, chunk := range merged {
		total += chunk.End - chunk.Start + 1
	}
	count := c.TCPChunks
	if count < 1 {
		return nil, fmt.Errorf("tcp-chunks must be at least 1")
	}
	size := (total + count - 1) / count
	var chunks []models.PortChunk
	for _, chunk := range merged {
		for start := chunk.Start; start <= chunk.End; start += size {
			end := min(start+size-1, chunk.End)
			chunks = append(chunks, models.PortChunk{Start: start, End: end})
		}
	}
	return chunks, nil
}

// GetMaxWorkers returns the effective max workers, auto-detecting if not set
func (c *Config) GetMaxWorkers() int {
	if c.MaxWorkers > 0 {
		return c.MaxWorkers
	}

	detected := DetectMaxWorkers()
	return int(float64(detected) * c.TargetUtilization)
}

func min(nums ...int) int {
	if len(nums) == 0 {
		return 0
	}
	m := nums[0]
	for _, n := range nums[1:] {
		if n < m {
			m = n
		}
	}
	return m
}
