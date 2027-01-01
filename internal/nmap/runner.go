package nmap

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Runner executes nmap commands
type Runner struct {
	Timing  string
	Verbose bool
	slots   chan struct{}
}

// NewRunner creates a new nmap runner
func NewRunner(timing string, verbose bool) *Runner {
	return &Runner{
		Timing:  timing,
		Verbose: verbose,
	}
}

// NewLimitedRunner shares one process budget across every pipeline stage.
func NewLimitedRunner(timing string, verbose bool, limit int) *Runner {
	r := NewRunner(timing, verbose)
	if limit < 1 {
		limit = 1
	}
	r.slots = make(chan struct{}, limit)
	return r
}

// RunRaw executes nmap with raw arguments
func (r *Runner) RunRaw(ctx context.Context, args []string, timeout time.Duration) (*NmapRun, error) {
	// Add XML output
	args = append(args, "-oX", "-")
	return r.run(ctx, args, timeout)
}

// ScanTCPFast runs a fast TCP scan (top 100 ports, no version detection)
// If skipPing is true, adds -Pn to skip nmap's host discovery (needed for Windows hosts or skip-discovery mode)
func (r *Runner) ScanTCPFast(ctx context.Context, host string, skipPing bool) (*NmapRun, error) {
	args := []string{}

	if skipPing {
		// Skip nmap's host discovery - scan even if host doesn't respond to probes
		// Required for: Windows hosts with firewall, skip-discovery mode
		args = append(args, "-Pn")
	}

	args = append(args,
		"-F",         // Fast mode (top 100 ports)
		"-R",         // Always resolve hostnames
		"-"+r.Timing, // Timing template
		"-oX", "-",   // XML output
		host,
	)

	return r.run(ctx, args, 3*time.Minute)
}

// ScanDeep runs service version detection on specific ports.
func (r *Runner) ScanDeep(ctx context.Context, host string, ports []int) (*NmapRun, error) {
	if len(ports) == 0 {
		return &NmapRun{}, nil
	}

	// Build port list
	portStrs := make([]string, len(ports))
	for i, p := range ports {
		portStrs[i] = strconv.Itoa(p)
	}
	portList := strings.Join(portStrs, ",")

	args := []string{
		"-Pn",          // Skip discovery
		"-p", portList, // Specific ports
		"-sV", // Version detection
		"-" + r.Timing,
		"-oX", "-", // XML output
		host,
	}

	// Timeout based on number of ports
	timeout := time.Duration(len(ports)*60+120) * time.Second
	if timeout > 30*time.Minute {
		timeout = 30 * time.Minute
	}

	return r.run(ctx, args, timeout)
}

// ScanUDPFast runs a fast UDP scan (top 100 ports)
func (r *Runner) ScanUDPFast(ctx context.Context, host string) (*NmapRun, error) {
	args := []string{
		"-Pn",          // Skip discovery
		"-sU",          // UDP scan
		"-F",           // Fast mode (top 100 ports)
		"-" + r.Timing, // Timing template
		"-oX", "-",     // XML output
		host,
	}

	return r.run(ctx, args, 15*time.Minute)
}

// ScanTCPChunk scans a specific range of TCP ports
func (r *Runner) ScanTCPChunk(ctx context.Context, host string, portStart, portEnd int) (*NmapRun, error) {
	portRange := fmt.Sprintf("%d-%d", portStart, portEnd)

	args := []string{
		"-Pn", // Skip discovery
		// Let nmap choose SYN when privileged or connect when unprivileged.
		"-p", portRange,
		"-" + r.Timing,
		"--max-retries", "1",
		"-oX", "-",
		host,
	}

	// Long timeout for full port scans - slow hosts need time
	timeout := 1 * time.Hour

	return r.run(ctx, args, timeout)
}

// ScanUDPChunk scans a specific range of UDP ports
func (r *Runner) ScanUDPChunk(ctx context.Context, host string, portStart, portEnd int) (*NmapRun, error) {
	portRange := fmt.Sprintf("%d-%d", portStart, portEnd)

	args := []string{
		"-Pn",
		"-sU", // UDP scan
		"-p", portRange,
		"-" + r.Timing,
		"--max-retries", "1",
		"-oX", "-",
		host,
	}

	// UDP is much slower - very long timeout
	timeout := 2 * time.Hour

	return r.run(ctx, args, timeout)
}

// run executes nmap with the given arguments
func (r *Runner) run(ctx context.Context, args []string, timeout time.Duration) (*NmapRun, error) {
	if r.slots != nil {
		select {
		case r.slots <- struct{}{}:
			defer func() { <-r.slots }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "nmap", args...)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if r.Verbose {
		fmt.Printf("[nmap] Running: nmap %s\n", strings.Join(args, " "))
	}

	startTime := time.Now()
	err := cmd.Run()
	duration := time.Since(startTime)

	if r.Verbose {
		fmt.Printf("[nmap] Completed in %s\n", duration)
	}

	var runErr error
	if ctx.Err() != nil {
		runErr = fmt.Errorf("nmap interrupted after %s: %w", duration, ctx.Err())
	} else if err != nil {
		runErr = fmt.Errorf("nmap failed: %w\nstderr: %s", err, stderr.String())
	}
	if stdout.Len() > 0 {
		result, parseErr := ParseXML(stdout.Bytes())
		if parseErr == nil {
			if result.RunStats.Finished.Exit == "error" && runErr == nil {
				runErr = fmt.Errorf("nmap reported an unsuccessful scan")
			}
			return result, runErr
		}
		if runErr == nil {
			runErr = fmt.Errorf("invalid nmap XML: %w", parseErr)
		}
	}
	if runErr != nil {
		return nil, runErr
	}
	return nil, fmt.Errorf("nmap produced no output")
}

// CheckNmapInstalled verifies that nmap is available
func CheckNmapInstalled() error {
	cmd := exec.Command("nmap", "--version")
	output, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("nmap not found: %w (ensure nmap is installed and in PATH)", err)
	}

	// Parse version from output
	lines := strings.Split(string(output), "\n")
	if len(lines) > 0 {
		fmt.Printf("Using: %s\n", strings.TrimSpace(lines[0]))
	}

	return nil
}
