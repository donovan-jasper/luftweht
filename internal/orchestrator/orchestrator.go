package orchestrator

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/donovan-jasper/luftweht/internal/config"
	"github.com/donovan-jasper/luftweht/internal/db"
	"github.com/donovan-jasper/luftweht/internal/models"
	"github.com/donovan-jasper/luftweht/internal/nmap"
)

// Orchestrator coordinates the scanning process
type Orchestrator struct {
	db        *db.DB
	nmap      *nmap.Runner
	config    *config.Config
	tcpChunks []models.PortChunk

	// Pipeline channels
	tcpQueue     chan string          // IPs to TCP scan
	deepQueue    chan int64           // Host IDs to deep scan
	fullTCPQueue chan models.ChunkJob // TCP chunk jobs
	fullUDPQueue chan models.ChunkJob // UDP chunk jobs
	svc2Queue    chan int64           // Host IDs for second service detection

	// Chunk progress tracking
	chunkProgress     map[int64]*models.HostChunkProgress
	chunkMutex        sync.RWMutex
	tcpChunksInFlight sync.WaitGroup // Tracks outstanding TCP chunk jobs
	udpChunksInFlight sync.WaitGroup // Tracks outstanding UDP chunk jobs

	// Ports already version-scanned during the first service phase.
	serviceDetected map[int64]map[int]bool
	serviceMutex    sync.RWMutex

	// Cancellation
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	errorMutex sync.Mutex
	scanErrors []error

	// Stats
	hostsDiscovered int32
	portsFound      int32
}

// NewOrchestrator creates a new scan orchestrator
func NewOrchestrator(database *db.DB, cfg *config.Config) *Orchestrator {
	ctx, cancel := context.WithCancel(context.Background())

	return &Orchestrator{
		db:              database,
		nmap:            nmap.NewLimitedRunner(cfg.Timing, cfg.Verbose, cfg.GetMaxWorkers()),
		config:          cfg,
		tcpQueue:        make(chan string, 1000),
		deepQueue:       make(chan int64, 1000),
		fullTCPQueue:    make(chan models.ChunkJob, 5000),
		fullUDPQueue:    make(chan models.ChunkJob, 5000),
		svc2Queue:       make(chan int64, 1000),
		chunkProgress:   make(map[int64]*models.HostChunkProgress),
		serviceDetected: make(map[int64]map[int]bool),
		ctx:             ctx,
		cancel:          cancel,
	}
}

// Run executes the scan pipeline
func (o *Orchestrator) Run(subnets []string) error {
	maxWorkers := o.config.GetMaxWorkers()
	fmt.Printf("Starting pipeline scan of %d subnet(s) with %d workers\n", len(subnets), maxWorkers)

	if err := nmap.CheckNmapInstalled(); err != nil {
		return err
	}
	var err error
	o.tcpChunks, err = o.config.TCPPortChunks()
	if err != nil {
		return err
	}
	if err := o.db.ValidateChunkPlan(models.ScanTypeFullTCP, o.tcpChunks); err != nil {
		return err
	}
	if o.config.SkipUDP {
		var pendingUDP bool
		if err := o.db.QueryRow("SELECT EXISTS(SELECT 1 FROM scan_progress WHERE scan_type='full_udp' AND status != 'complete')").Scan(&pendingUDP); err != nil {
			return err
		}
		if pendingUDP {
			return fmt.Errorf("database contains unfinished UDP scans; resume with --udp or use a new --db file for TCP-only scanning")
		}
	}

	var tcpWorkers, serviceWorkers sync.WaitGroup

	// Start worker pools for each phase
	// TCP scan workers
	for i := 0; i < maxWorkers; i++ {
		o.wg.Add(1)
		tcpWorkers.Add(1)
		go func() {
			defer tcpWorkers.Done()
			o.tcpWorker()
		}()
	}

	// Deep scan workers (fewer, they're slower)
	deepWorkers := maxWorkers / 2
	if deepWorkers < 1 {
		deepWorkers = 1
	}
	if !o.config.SkipService {
		for i := 0; i < deepWorkers; i++ {
			o.wg.Add(1)
			serviceWorkers.Add(1)
			go func() {
				defer serviceWorkers.Done()
				o.deepWorker()
			}()
		}
	}

	// Full TCP chunk workers
	for i := 0; i < maxWorkers; i++ {
		o.wg.Add(1)
		go o.fullTCPWorker()
	}

	// Full UDP chunk workers
	fullUDPWorkers := maxWorkers / 2
	if fullUDPWorkers < 1 {
		fullUDPWorkers = 1
	}
	if !o.config.SkipUDP {
		for i := 0; i < fullUDPWorkers; i++ {
			o.wg.Add(1)
			go o.fullUDPWorker()
		}
	}

	// Service detection round 2 workers
	if !o.config.SkipService {
		for i := 0; i < deepWorkers; i++ {
			o.wg.Add(1)
			go o.svc2Worker()
		}
	}

	// Add guard counts to prevent premature closure - will be decremented when pipeline setup complete
	o.tcpChunksInFlight.Add(1) // Guard for TCP
	o.udpChunksInFlight.Add(1) // Guard for UDP

	// Each queue closes only after all of its producers have finished.
	o.wg.Add(2)
	go func() {
		defer o.wg.Done()
		if o.config.Verbose {
			fmt.Println("[DEBUG] TCP chunk closer goroutine started, waiting for chunks...")
		}
		o.tcpChunksInFlight.Wait() // Wait for all TCP chunks to complete
		if o.config.Verbose {
			fmt.Println("[DEBUG] All TCP chunks complete, closing fullTCPQueue and releasing UDP guard")
		}
		close(o.fullTCPQueue)
		if o.config.SkipUDP {
			close(o.svc2Queue)
		}

		// Now that TCP is done, release the UDP guard
		// UDP chunks have been queued by fullTCPWorker, so the queue can now close when they finish
		o.udpChunksInFlight.Done() // Release UDP guard
	}()

	// UDP producers include the final TCP chunk of each host.
	go func() {
		defer o.wg.Done()
		if o.config.Verbose {
			fmt.Println("[DEBUG] UDP chunk closer goroutine started, waiting for chunks...")
		}
		o.udpChunksInFlight.Wait() // Wait for all UDP chunks to complete
		if o.config.Verbose {
			fmt.Println("[DEBUG] All UDP chunks complete, closing fullUDPQueue")
		}
		close(o.fullUDPQueue)
		if !o.config.SkipUDP {
			close(o.svc2Queue)
		}
	}()

	// Either run discovery or queue all IPs directly
	if o.config.SkipDiscovery {
		fmt.Println("\n[Pipeline] Skipping discovery, scanning all IPs directly...")
		o.queueAllIPs(subnets)
	} else {
		fmt.Println("\n[Pipeline] Starting discovery + scans...")
		o.runDiscovery(subnets)
	}

	// Close TCP queue when discovery/queueing done
	close(o.tcpQueue)
	tcpWorkers.Wait()
	close(o.deepQueue)
	serviceWorkers.Wait()

	// Release TCP guard - pipeline setup is complete
	// Note: UDP guard is released when TCP completes (in the TCP closure goroutine)
	// because UDP chunks are only queued after TCP chunks finish
	o.tcpChunksInFlight.Done() // Release TCP guard

	// Wait for all workers
	o.wg.Wait()

	if err := o.ctx.Err(); err != nil {
		return err
	}
	if len(o.scanErrors) > 0 {
		return fmt.Errorf("%d scan operation(s) failed; rerun to retry: %w", len(o.scanErrors), o.scanErrors[0])
	}
	o.printSummary()
	return nil
}

// runDiscovery runs parallel discovery and feeds hosts into TCP queue
func (o *Orchestrator) runDiscovery(subnets []string) {
	discovered := make(map[string]bool)
	// Resume work already admitted to the database even if ping probes now fail.
	// The current targets remain authoritative; never widen scope to another run.
	ips, err := o.db.UnfinishedHostIPs()
	if err != nil {
		o.recordError(err)
		return
	}
	for _, ip := range ips {
		if !inTargetScope(ip, subnets) {
			continue
		}
		discovered[ip] = true
		atomic.AddInt32(&o.hostsDiscovered, 1)
		fmt.Printf("[resume] %s: retrying saved unfinished host\n", ip)
		select {
		case o.tcpQueue <- ip:
		case <-o.ctx.Done():
			return
		}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, o.config.GetMaxWorkers())

	// Split into /24 chunks
	var chunks []string
	for _, subnet := range subnets {
		chunks = append(chunks, splitSubnet(subnet)...)
	}
	var probePorts []string
	for _, port := range []int{22, 80, 443, 3389, 8080, 8443} {
		if o.selectedTCPPort(port) {
			probePorts = append(probePorts, strconv.Itoa(port))
		}
	}
	if len(probePorts) == 0 {
		for _, chunk := range o.tcpChunks {
			probePorts = append(probePorts, strconv.Itoa(chunk.Start))
			if len(probePorts) == 6 {
				break
			}
		}
	}
	probeList := strings.Join(probePorts, ",")

	methods := []struct {
		name string
		flag string
	}{
		{"ICMP", "-PE"},
		{"TCP-SYN", "-PS" + probeList},
		{"TCP-ACK", "-PA" + probeList},
		{"ARP", "-PR"},
	}
	if os.Geteuid() != 0 {
		// Nmap can discover with connect probes without raw-socket privileges.
		methods = methods[1:2]
	}
	fmt.Printf("Discovery: %d chunks (%d methods each)\n", len(chunks), len(methods))

	for _, chunk := range chunks {
		for _, method := range methods {
			chunk := chunk
			method := method
			wg.Add(1)

			go func() {
				sem <- struct{}{}
				defer func() { <-sem }()
				defer wg.Done()

				args := []string{"-sn"}
				if method.flag != "" {
					args = append(args, method.flag)
				}
				args = append(args, chunk)

				result, err := o.nmap.RunRaw(o.ctx, args, 3*time.Minute)
				if err != nil {
					if o.ctx.Err() != nil {
						return
					}
					o.recordError(fmt.Errorf("%s discovery on %s: %w", method.name, chunk, err))
				}
				if result == nil {
					return
				}

				// Process discovered hosts immediately
				hosts := result.ToModelHosts(chunk)
				for _, h := range hosts {
					if h.IP == "" {
						continue
					}

					mu.Lock()
					isNew := !discovered[h.IP]
					if isNew {
						discovered[h.IP] = true
					}
					mu.Unlock()

					if isNew {
						// Insert to DB
						_, err := o.db.InsertHost(h.IP, h.Hostname, chunk)
						if err == nil {
							atomic.AddInt32(&o.hostsDiscovered, 1)
							// Immediately queue for TCP scan
							select {
							case o.tcpQueue <- h.IP:
							case <-o.ctx.Done():
								return
							}
						}
					}
				}
			}()
		}
	}

	wg.Wait()
	fmt.Printf("Discovery complete: %d hosts\n", atomic.LoadInt32(&o.hostsDiscovered))
}

func inTargetScope(ip string, targets []string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, target := range targets {
		if prefix, err := netip.ParsePrefix(target); err == nil && prefix.Contains(addr) {
			return true
		}
		if targetAddr, err := netip.ParseAddr(target); err == nil && targetAddr == addr {
			return true
		}
	}
	return false
}

// queueAllIPs generates all IPs from subnets and queues them directly for TCP scanning
// This bypasses discovery for firewall-heavy networks where probes get blocked or spoofed
func (o *Orchestrator) queueAllIPs(subnets []string) {
	seen := make(map[string]bool)
	for _, subnet := range subnets {
		err := walkTargetIPs(o.ctx, subnet, func(ip string) error {
			if seen[ip] {
				return nil
			}
			seen[ip] = true
			if _, err := o.db.InsertHost(ip, "", subnet); err != nil {
				o.recordError(err)
				return nil
			}
			atomic.AddInt32(&o.hostsDiscovered, 1)
			select {
			case o.tcpQueue <- ip:
				return nil
			case <-o.ctx.Done():
				return o.ctx.Err()
			}
		})
		if err != nil {
			if o.ctx.Err() != nil {
				return
			}
			o.recordError(err)
		}
	}
	fmt.Printf("Queued %d IPs for direct TCP scanning\n", len(seen))
}

// walkTargetIPs streams the original IPv4 network without expanding it in RAM.
// /31 and /32 have no network/broadcast addresses to exclude.
func walkTargetIPs(ctx context.Context, target string, visit func(string) error) error {
	prefix, err := netip.ParsePrefix(target)
	if err != nil {
		ip, addrErr := netip.ParseAddr(target)
		if addrErr != nil || !ip.Is4() {
			return fmt.Errorf("invalid IPv4 target: %s", target)
		}
		prefix = netip.PrefixFrom(ip, 32)
	}
	if !prefix.Addr().Is4() {
		return fmt.Errorf("direct scanning requires an IPv4 target: %s", target)
	}
	prefix = prefix.Masked()
	for ip := prefix.Addr(); prefix.Contains(ip); ip = ip.Next() {
		if err := ctx.Err(); err != nil {
			return err
		}
		if prefix.Bits() <= 30 && (ip == prefix.Addr() || !prefix.Contains(ip.Next())) {
			continue
		}
		if err := visit(ip.String()); err != nil {
			return err
		}
	}
	return nil
}

// tcpWorker processes TCP scans
func (o *Orchestrator) tcpWorker() {
	defer o.wg.Done()

	for ip := range o.tcpQueue {
		select {
		case <-o.ctx.Done():
			return
		default:
		}

		host, err := o.db.GetHostByIP(ip)
		if err != nil {
			continue
		}

		o.db.UpdateHostStatus(host.ID, models.HostStatusTCPScanning)
		if o.config.TCPPorts != "" && o.config.TCPPorts != "1-65535" {
			// A custom port scope must not also probe the default fast ports.
			o.queueFullTCPChunks(host.ID)
			continue
		}

		// Use -Pn in skip-discovery mode (we haven't verified hosts are up)
		result, err := o.nmap.ScanTCPFast(o.ctx, ip, o.config.SkipDiscovery)
		if err != nil {
			o.db.UpdateHostStatus(host.ID, models.HostStatusTCPDone)
			o.queueNextPhase(host.ID, false)
			continue
		}

		// Save ports
		hasOpenPorts := false
		if len(result.Hosts) > 0 {
			ports := result.Hosts[0].ToModelPorts(host.ID)
			if len(ports) > 0 {
				o.db.InsertPorts(ports)
				atomic.AddInt32(&o.portsFound, int32(len(ports)))
				hasOpenPorts = true
			}
		}

		o.db.UpdateHostStatus(host.ID, models.HostStatusTCPDone)
		o.queueNextPhase(host.ID, hasOpenPorts)
	}

}

// queueNextPhase queues a host for the next scan phase
func (o *Orchestrator) queueNextPhase(hostID int64, hasOpenPorts bool) {
	// If deep scan enabled and has open ports, queue for deep scan
	if !o.config.SkipService && hasOpenPorts {
		select {
		case o.deepQueue <- hostID:
		case <-o.ctx.Done():
		}
		return
	}

	// If service detection is skipped, queue directly for full TCP
	if o.config.SkipService {
		o.queueFullTCPChunks(hostID)
		return
	}

	// Otherwise, queue for full TCP (no open ports in fast scan case)
	o.queueFullTCPChunks(hostID)
}

// deepWorker processes deep scans
func (o *Orchestrator) deepWorker() {
	defer o.wg.Done()

	for hostID := range o.deepQueue {
		select {
		case <-o.ctx.Done():
			return
		default:
		}

		host, err := o.db.GetHostByID(hostID)
		if err != nil {
			continue
		}

		ports, err := o.db.GetOpenPorts(hostID, "tcp")
		if err != nil || len(ports) == 0 {
			o.db.UpdateHostStatus(hostID, models.HostStatusSVCDone)

			// Still queue for full TCP scan
			o.queueFullTCPChunks(hostID)
			continue
		}

		o.db.UpdateHostStatus(hostID, models.HostStatusSVCScanning)

		// Build port list (excluding brittle)
		var portNums []int
		for _, p := range ports {
			if !isBrittlePort(p.Port) {
				portNums = append(portNums, p.Port)
			}
		}

		if len(portNums) > 0 {
			result, err := o.nmap.ScanDeep(o.ctx, host.IP, portNums)
			if err == nil && len(result.Hosts) > 0 {
				updatedPorts := result.Hosts[0].ToModelPorts(hostID)
				if err := o.db.InsertPorts(updatedPorts); err != nil {
					o.recordError(fmt.Errorf("%s: save service results: %w", host.IP, err))
				} else {
					o.serviceMutex.Lock()
					o.serviceDetected[hostID] = make(map[int]bool)
					for _, port := range portNums {
						o.serviceDetected[hostID][port] = true
					}
					o.serviceMutex.Unlock()
				}
			}
		}

		o.db.UpdateHostStatus(hostID, models.HostStatusSVCDone)

		// Queue full TCP scan chunks
		o.queueFullTCPChunks(hostID)
	}

	// Don't close fullTCPQueue here - it will be closed when all chunk work is done
}

// queueFullTCPChunks queues all TCP port chunks for a host
func (o *Orchestrator) queueFullTCPChunks(hostID int64) {
	chunks := o.tcpChunks

	// Check for existing progress (resume support)
	progress, err := o.db.GetHostChunkProgress(hostID, models.ScanTypeFullTCP)
	if err != nil || progress.TotalChunks == 0 {
		// Create new chunk jobs
		_, err := o.db.CreateChunkJobs(hostID, models.ScanTypeFullTCP, chunks)
		if err != nil {
			fmt.Printf("[ERROR] Failed to create TCP chunk jobs for host %d: %v\n", hostID, err)
			return
		}

		// Initialize progress
		o.chunkMutex.Lock()
		o.chunkProgress[hostID] = &models.HostChunkProgress{
			HostID:          hostID,
			ScanType:        models.ScanTypeFullTCP,
			CompletedChunks: make(map[int]bool),
			TotalChunks:     len(chunks),
		}
		o.chunkMutex.Unlock()
	} else {
		// Restore progress for resume
		o.chunkMutex.Lock()
		o.chunkProgress[hostID] = progress
		o.chunkMutex.Unlock()
	}

	o.db.UpdateHostStatus(hostID, models.HostStatusFullTCPScanning)

	// Check if all chunks already complete (resume case)
	o.chunkMutex.RLock()
	allComplete := o.chunkProgress[hostID].IsComplete()
	o.chunkMutex.RUnlock()

	if allComplete {
		// Already done, advance to next phase
		o.db.UpdateHostStatus(hostID, models.HostStatusFullTCPDone)

		if !o.config.SkipUDP {
			o.queueFullUDPChunks(hostID)
		} else {
			o.queueFinalService(hostID)
		}
		return
	}

	// Find first incomplete chunk
	nextChunkIndex := -1
	o.chunkMutex.RLock()
	for i := 0; i < len(chunks); i++ {
		if !o.chunkProgress[hostID].CompletedChunks[i] {
			nextChunkIndex = i
			break
		}
	}
	o.chunkMutex.RUnlock()

	// Queue only that chunk
	if nextChunkIndex >= 0 {
		o.queueNextTCPChunk(hostID, nextChunkIndex)
	}
}

// queueNextTCPChunk queues a specific TCP chunk for a host
func (o *Orchestrator) queueNextTCPChunk(hostID int64, chunkIndex int) {
	chunks := o.tcpChunks

	if chunkIndex < 0 || chunkIndex >= len(chunks) {
		return
	}

	host, err := o.db.GetHostByID(hostID)
	if err != nil {
		return
	}

	chunk := chunks[chunkIndex]

	// Look up the progress ID for this chunk
	progressID, err := o.db.GetChunkProgressID(hostID, models.ScanTypeFullTCP, chunk.Start, chunk.End)
	if err != nil {
		if o.config.Verbose {
			fmt.Printf("[DEBUG] queueNextTCPChunk: Failed to get progress ID for host %d chunk %d: %v\n", hostID, chunkIndex, err)
		}
		return
	}

	job := models.ChunkJob{
		HostID:     hostID,
		Host:       host,
		ChunkIndex: chunkIndex,
		PortStart:  chunk.Start,
		PortEnd:    chunk.End,
		Protocol:   "tcp",
		ProgressID: progressID,
	}

	// Track this chunk as in-flight work
	o.tcpChunksInFlight.Add(1)
	if o.config.Verbose {
		fmt.Printf("[DEBUG] queueNextTCPChunk: Adding TCP chunk %d for host %d (tcpChunksInFlight++)\n", chunkIndex, hostID)
	}

	select {
	case o.fullTCPQueue <- job:
		if o.config.Verbose {
			fmt.Printf("[DEBUG] queueNextTCPChunk: Successfully queued TCP chunk %d for host %d\n", chunkIndex, hostID)
		}
	case <-o.ctx.Done():
		if o.config.Verbose {
			fmt.Printf("[DEBUG] queueNextTCPChunk: Context cancelled while queueing chunk %d for host %d\n", chunkIndex, hostID)
		}
		o.tcpChunksInFlight.Done() // Decrement if cancelled
		return
	}
}

// queueFullUDPChunks queues all UDP port chunks for a host
func (o *Orchestrator) queueFullUDPChunks(hostID int64) {
	chunks := models.DefaultUDPChunks()

	// Check for existing progress (resume support)
	progress, err := o.db.GetHostChunkProgress(hostID, models.ScanTypeFullUDP)
	if err != nil || progress.TotalChunks == 0 {
		// Create new chunk jobs
		_, err := o.db.CreateChunkJobs(hostID, models.ScanTypeFullUDP, chunks)
		if err != nil {
			fmt.Printf("[ERROR] Failed to create UDP chunk jobs for host %d: %v\n", hostID, err)
			return
		}

		// Initialize progress
		o.chunkMutex.Lock()
		o.chunkProgress[hostID] = &models.HostChunkProgress{
			HostID:          hostID,
			ScanType:        models.ScanTypeFullUDP,
			CompletedChunks: make(map[int]bool),
			TotalChunks:     len(chunks),
		}
		o.chunkMutex.Unlock()
	} else {
		// Restore progress for resume
		o.chunkMutex.Lock()
		o.chunkProgress[hostID] = progress
		o.chunkMutex.Unlock()
	}

	o.db.UpdateHostStatus(hostID, models.HostStatusFullUDPScanning)

	// Check if all chunks already complete (resume case)
	o.chunkMutex.RLock()
	allComplete := o.chunkProgress[hostID].IsComplete()
	o.chunkMutex.RUnlock()

	if allComplete {
		// Already done, advance to next phase
		o.db.UpdateHostStatus(hostID, models.HostStatusFullUDPDone)
		o.queueFinalService(hostID)
		return
	}

	// Find first incomplete chunk
	nextChunkIndex := -1
	o.chunkMutex.RLock()
	for i := 0; i < len(chunks); i++ {
		if !o.chunkProgress[hostID].CompletedChunks[i] {
			nextChunkIndex = i
			break
		}
	}
	o.chunkMutex.RUnlock()

	// Queue only that chunk
	if nextChunkIndex >= 0 {
		o.queueNextUDPChunk(hostID, nextChunkIndex)
	}
}

// queueNextUDPChunk queues a specific UDP chunk for a host
func (o *Orchestrator) queueNextUDPChunk(hostID int64, chunkIndex int) {
	chunks := models.DefaultUDPChunks()

	if chunkIndex < 0 || chunkIndex >= len(chunks) {
		return
	}

	host, err := o.db.GetHostByID(hostID)
	if err != nil {
		return
	}

	chunk := chunks[chunkIndex]

	// Look up the progress ID for this chunk
	progressID, err := o.db.GetChunkProgressID(hostID, models.ScanTypeFullUDP, chunk.Start, chunk.End)
	if err != nil {
		if o.config.Verbose {
			fmt.Printf("[DEBUG] queueNextUDPChunk: Failed to get progress ID for host %d chunk %d: %v\n", hostID, chunkIndex, err)
		}
		return
	}

	job := models.ChunkJob{
		HostID:     hostID,
		Host:       host,
		ChunkIndex: chunkIndex,
		PortStart:  chunk.Start,
		PortEnd:    chunk.End,
		Protocol:   "udp",
		ProgressID: progressID,
	}

	// Track this chunk as in-flight work
	o.udpChunksInFlight.Add(1)
	if o.config.Verbose {
		fmt.Printf("[DEBUG] queueNextUDPChunk: Adding UDP chunk %d for host %d (udpChunksInFlight++)\n", chunkIndex, hostID)
	}

	select {
	case o.fullUDPQueue <- job:
		if o.config.Verbose {
			fmt.Printf("[DEBUG] queueNextUDPChunk: Successfully queued UDP chunk %d for host %d\n", chunkIndex, hostID)
		}
	case <-o.ctx.Done():
		if o.config.Verbose {
			fmt.Printf("[DEBUG] queueNextUDPChunk: Context cancelled while queueing chunk %d for host %d\n", chunkIndex, hostID)
		}
		o.udpChunksInFlight.Done() // Decrement if cancelled
		return
	}
}

// Workers retain a host through its remaining chunks. Sending follow-up jobs
// back into their own bounded input queue can deadlock every consumer.
func (o *Orchestrator) fullTCPWorker() {
	defer o.wg.Done()
	for job := range o.fullTCPQueue {
		o.runHostChunks(job, models.ScanTypeFullTCP, o.tcpChunks)
		o.tcpChunksInFlight.Done()
	}
}

func (o *Orchestrator) fullUDPWorker() {
	defer o.wg.Done()
	for job := range o.fullUDPQueue {
		o.runHostChunks(job, models.ScanTypeFullUDP, models.DefaultUDPChunks())
		o.udpChunksInFlight.Done()
	}
}

func (o *Orchestrator) runHostChunks(job models.ChunkJob, scanType models.ScanType, chunks []models.PortChunk) {
	for index := job.ChunkIndex; index < len(chunks); index++ {
		if o.ctx.Err() != nil {
			return
		}
		o.chunkMutex.RLock()
		alreadyComplete := o.chunkProgress[job.HostID].CompletedChunks[index]
		o.chunkMutex.RUnlock()
		if alreadyComplete {
			continue
		}

		chunk := chunks[index]
		id, err := o.db.GetChunkProgressID(job.HostID, scanType, chunk.Start, chunk.End)
		if err != nil {
			o.recordError(err)
			return
		}
		if err := o.db.UpdateScanProgressStatus(id, models.ProgressStatusRunning, ""); err != nil {
			o.recordError(err)
			return
		}
		var result *nmap.NmapRun
		fmt.Printf("[%s] %s ports %d-%d (%d/%d)\n", scanType, job.Host.IP, chunk.Start, chunk.End, index+1, len(chunks))
		if scanType == models.ScanTypeFullTCP {
			result, err = o.nmap.ScanTCPChunk(o.ctx, job.Host.IP, chunk.Start, chunk.End)
		} else {
			result, err = o.nmap.ScanUDPChunk(o.ctx, job.Host.IP, chunk.Start, chunk.End)
		}
		if o.ctx.Err() != nil {
			o.recordError(o.db.UpdateScanProgressStatus(id, models.ProgressStatusPending, ""))
			return
		}
		// Preserve parseable partial results, but keep failed chunks retryable.
		if result != nil && len(result.Hosts) > 0 {
			ports := result.Hosts[0].ToModelPorts(job.HostID)
			if saveErr := o.db.InsertPorts(ports); saveErr != nil {
				err = saveErr
			}
		}
		status, message := models.ProgressStatusComplete, ""
		if err != nil {
			status, message = models.ProgressStatusFailed, err.Error()
			o.recordError(fmt.Errorf("%s %s ports %d-%d: %w", job.Host.IP, scanType, chunk.Start, chunk.End, err))
		}
		o.recordError(o.db.UpdateScanProgressStatus(id, status, message))
	}
	if o.ctx.Err() != nil {
		return
	}
	if scanType == models.ScanTypeFullTCP {
		o.recordError(o.db.UpdateHostStatus(job.HostID, models.HostStatusFullTCPDone))
		if !o.config.SkipUDP {
			o.queueFullUDPChunks(job.HostID)
			return
		}
	} else {
		o.recordError(o.db.UpdateHostStatus(job.HostID, models.HostStatusFullUDPDone))
	}
	o.queueFinalService(job.HostID)
}

func (o *Orchestrator) recordError(err error) {
	if err == nil {
		return
	}
	o.errorMutex.Lock()
	o.scanErrors = append(o.scanErrors, err)
	o.errorMutex.Unlock()
}

func (o *Orchestrator) finishHost(hostID int64) {
	var incomplete int
	err := o.db.QueryRow(`SELECT COUNT(*) FROM scan_progress
		WHERE host_id = ? AND status != 'complete'
		AND (scan_type = 'full_tcp' OR (scan_type = 'full_udp' AND ?))`, hostID, !o.config.SkipUDP).Scan(&incomplete)
	if err != nil {
		o.recordError(err)
		return
	}
	status := models.HostStatusComplete
	if incomplete > 0 {
		status = models.HostStatusFailed
		o.recordError(fmt.Errorf("host %d has %d incomplete scan chunks", hostID, incomplete))
	}
	o.recordError(o.db.UpdateHostStatus(hostID, status))
}

// queueFinalService finishes directly when service detection is disabled.
func (o *Orchestrator) queueFinalService(hostID int64) {
	if o.config.SkipService {
		o.finishHost(hostID)
		return
	}
	select {
	case o.svc2Queue <- hostID:
	case <-o.ctx.Done():
	}
}

// svc2Worker performs second service detection on newly discovered ports
func (o *Orchestrator) svc2Worker() {
	defer o.wg.Done()

	for hostID := range o.svc2Queue {
		select {
		case <-o.ctx.Done():
			return
		default:
		}

		host, err := o.db.GetHostByID(hostID)
		if err != nil {
			o.finishHost(hostID)
			continue
		}

		// Nmap's port-name guess is not version detection. Include all open
		// TCP ports that were not actually scanned during the first phase.
		ports, err := o.db.GetOpenPorts(hostID, "tcp")
		if err != nil {
			o.recordError(err)
			o.db.UpdateHostStatus(hostID, models.HostStatusFailed)
			continue
		}
		var portNums []int
		o.serviceMutex.RLock()
		for _, p := range ports {
			if o.selectedTCPPort(p.Port) && !o.serviceDetected[hostID][p.Port] && !isBrittlePort(p.Port) {
				portNums = append(portNums, p.Port)
			}
		}
		o.serviceMutex.RUnlock()
		o.recordError(o.db.UpdateHostStatus(hostID, models.HostStatusSVC2Scanning))

		if len(portNums) > 0 {
			fmt.Printf("[service] %s: detecting %d TCP services\n", host.IP, len(portNums))
			if o.config.Verbose {
				fmt.Printf("[SVC2] %s - scanning %d new ports\n",
					host.IP, len(portNums))
			}

			result, err := o.nmap.ScanDeep(o.ctx, host.IP, portNums)
			if o.ctx.Err() != nil {
				return
			}
			if err != nil {
				o.recordError(fmt.Errorf("%s service detection: %w", host.IP, err))
				o.db.UpdateHostStatus(hostID, models.HostStatusFailed)
				continue
			}
			if err == nil && len(result.Hosts) > 0 {
				updatedPorts := result.Hosts[0].ToModelPorts(hostID)
				if err := o.db.InsertPorts(updatedPorts); err != nil {
					o.recordError(fmt.Errorf("%s: save service results: %w", host.IP, err))
					o.recordError(o.db.UpdateHostStatus(hostID, models.HostStatusFailed))
					continue
				}
			}
		}

		o.finishHost(hostID)
	}
}

func (o *Orchestrator) selectedTCPPort(port int) bool {
	for _, chunk := range o.tcpChunks {
		if port >= chunk.Start && port <= chunk.End {
			return true
		}
	}
	return false
}

func (o *Orchestrator) openPortCount() int {
	var count int
	o.db.QueryRow("SELECT COUNT(*) FROM ports WHERE state = 'open'").Scan(&count)
	return count
}

// printSummary prints final statistics
func (o *Orchestrator) printSummary() {
	stats, _ := o.db.GetScanStats()

	line := "══════════════════════════════════════════════════"
	fmt.Println("\n" + line)
	fmt.Println("SCAN COMPLETE")
	fmt.Println(line)
	fmt.Printf("Hosts discovered:  %d\n", atomic.LoadInt32(&o.hostsDiscovered))
	fmt.Printf("Open ports found:  %d\n", stats["open_ports"])
	fmt.Printf("Results saved to:  %s\n", o.config.DBPath)
	fmt.Println(line)
}

// Stop gracefully stops the orchestrator
func (o *Orchestrator) Stop() {
	o.cancel()
}

// splitSubnet splits a large subnet into /24 chunks
func splitSubnet(target string) []string {
	prefix, err := netip.ParsePrefix(target)
	if err != nil || !prefix.Addr().Is4() {
		return []string{target}
	}
	prefix = prefix.Masked()
	if prefix.Bits() >= 24 {
		return []string{prefix.String()}
	}
	var chunks []string
	for ip := prefix.Addr(); prefix.Contains(ip); {
		chunks = append(chunks, netip.PrefixFrom(ip, 24).String())
		addr := ip.As4()
		for i := 2; i >= 0; i-- {
			addr[i]++
			if addr[i] != 0 {
				break
			}
		}
		next := netip.AddrFrom4(addr)
		if next.Compare(ip) <= 0 {
			break
		}
		ip = next
	}
	return chunks
}

// isBrittlePort returns true if aggressive scanning might cause issues
func isBrittlePort(port int) bool {
	brittle := map[int]bool{
		9100: true, // Printer
		515:  true, // LPD
		631:  true, // CUPS
	}
	return brittle[port]
}
