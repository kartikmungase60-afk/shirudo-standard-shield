package main

import (
	"bytes"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	_ "github.com/mattn/go-sqlite3"
)

const (
	PinRoot         = "/sys/fs/bpf/shirudo"
	DefaultDBPath   = "/var/lib/shirudo/buffer.db"
	DefaultEnvFile  = "/etc/avelix-shield/.env"
	CloudflareV4URL = "https://www.cloudflare.com/ips-v4"
	ListenAddr      = "0.0.0.0:9090"
)

type HubConfig struct {
	HubURL string
	APIKey string
	DBPath string
}

type HubIngestStats struct {
	TotalRx        uint64 `json:"totalRx"`
	TotalPass      uint64 `json:"totalPass"`
	TotalDrop      uint64 `json:"totalDrop"`
	RxPps          uint64 `json:"rxPps"`
	PassPps        uint64 `json:"passPps"`
	DropPps        uint64 `json:"dropPps"`
	SynDrop        uint64 `json:"synDrop"`
	UdpDrop        uint64 `json:"udpDrop"`
	IcmpDrop       uint64 `json:"icmpDrop"`
	MalformedDrop  uint64 `json:"malformedDrop"`
	BlacklistDrop  uint64 `json:"blacklistDrop"`
	ClosedPortDrop uint64 `json:"closedPortDrop"`
	AutobanEvents  uint64 `json:"autobanEvents"`
}

type HubBanEntry struct {
	IP     string `json:"ip"`
	Reason string `json:"reason"`
	Drops  uint64 `json:"drops"`
}

type HubNodeResources struct {
	CPUPercent       float64 `json:"cpuPercent"`
	MemoryUsedBytes  uint64  `json:"memoryUsedBytes"`
	MemoryTotalBytes uint64  `json:"memoryTotalBytes"`
	DiskUsedBytes    uint64  `json:"diskUsedBytes"`
	DiskTotalBytes   uint64  `json:"diskTotalBytes"`
	NetInBps         float64 `json:"netInBps"`
	NetOutBps        float64 `json:"netOutBps"`
}

type HubIngestFrame struct {
	Timestamp           int64            `json:"timestamp"`
	CPUCores            int              `json:"cpuCores"`
	XDPAttached         bool             `json:"xdpAttached"`
	TCAttached          bool             `json:"tcAttached"`
	KernelTuningApplied bool             `json:"kernelTuningApplied"`
	Resources           HubNodeResources `json:"resources"`
	Stats               HubIngestStats   `json:"stats"`
	ActiveBans          []HubBanEntry    `json:"activeBans"`
	BufferedOffline     bool             `json:"bufferedOffline"`
}

type HubIngestAudit struct {
	Timestamp       int64  `json:"timestamp"`
	EventType       string `json:"eventType"`
	Vector          string `json:"vector"`
	RxPps           uint64 `json:"rxPps"`
	DropPps         uint64 `json:"dropPps"`
	AutobanCount    uint64 `json:"autobanCount"`
	BufferedOffline bool   `json:"bufferedOffline"`
	Message         string `json:"message"`
}

type HubIngestPayload struct {
	Frames    []HubIngestFrame `json:"frames"`
	AuditLogs []HubIngestAudit `json:"auditLogs"`
}

type BanEntry struct {
	IP          string `json:"ip"`
	Reason      uint32 `json:"reason"`
	ReasonLabel string `json:"reason_label"`
	Drops       uint64 `json:"drops"`
}

type AttackEvent struct {
	Timestamp   int64  `json:"timestamp"`
	Vector      string `json:"vector"`
	DropPPS     uint64 `json:"drop_pps"`
	AutobansPPS uint64 `json:"autoban_pps"`
	RxPPS       uint64 `json:"rx_pps"`
}

type HistoryPoint struct {
	Timestamp int64  `json:"timestamp"`
	RxPPS     uint64 `json:"rx_pps"`
	PassPPS   uint64 `json:"pass_pps"`
	DropPPS   uint64 `json:"drop_pps"`
}

type TrackerSnapshot struct {
	Iface         string            `json:"iface"`
	Timestamp     int64             `json:"timestamp"`
	CPUCores      int               `json:"cpu_cores"`
	XDPAttached   bool              `json:"xdp_attached"`
	TCAttached    bool              `json:"tc_attached"`
	Totals        map[string]uint64 `json:"totals"`
	PPS           map[string]uint64 `json:"pps"`
	ActiveBans    []BanEntry        `json:"active_bans"`
	RecentAttacks []AttackEvent     `json:"recent_attacks"`
	History       []HistoryPoint    `json:"history"`
	OpenPorts     []string          `json:"open_ports"`
}

var (
	mu       sync.RWMutex
	latest   TrackerSnapshot
	history  []HistoryPoint
	statKeys = map[uint32]string{
		0: "total_rx", 1: "pass", 2: "allowlist_pass", 3: "udp_flow_pass",
		4: "malformed_drop", 5: "blacklist_drop", 6: "closed_port_drop",
		7: "syn_limit_drop", 8: "udp_limit_drop", 9: "icmp_limit_drop",
		10: "global_cap_drop", 11: "autoban_events",
	}
)

func banReasonLabel(r uint32) string {
	switch r {
	case 1:
		return "BAN_SYN_FLOOD"
	case 2:
		return "BAN_UDP_FLOOD"
	case 3:
		return "BAN_ICMP_FLOOD"
	case 4:
		return "BAN_TOTAL_PPS"
	case 5:
		return "BAN_MALFORMED"
	default:
		return "BAN_UNKNOWN"
	}
}

func loadHubConfig() HubConfig {
	envMap := map[string]string{}
	envPath := os.Getenv("AVELIX_ENV_FILE")
	if envPath == "" {
		envPath = DefaultEnvFile
	}
	if raw, err := os.ReadFile(envPath); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			parts := strings.SplitN(trimmed, "=", 2)
			if len(parts) == 2 {
				k := strings.TrimSpace(parts[0])
				v := strings.Trim(strings.TrimSpace(parts[1]), `"'`)
				envMap[k] = v
			}
		}
	}
	get := func(k string) string {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
		return strings.TrimSpace(envMap[k])
	}
	dbPath := get("AVELIX_BUFFER_DB")
	if dbPath == "" {
		dbPath = DefaultDBPath
	}
	return HubConfig{
		HubURL: strings.TrimRight(get("AVELIX_HUB_URL"), "/"),
		APIKey: get("AVELIX_API_KEY"),
		DBPath: dbPath,
	}
}

func defaultIface() string {
	if v := os.Getenv("AVELIX_IFACE"); v != "" {
		return v
	}
	if v := os.Getenv("SHIRUDO_IFACE"); v != "" {
		return v
	}
	out, err := exec.Command("ip", "route", "show", "default").Output()
	if err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			for i := 0; i+1 < len(fields); i++ {
				if fields[i] == "dev" {
					return fields[i+1]
				}
			}
		}
	}
	return "ens3"
}

func checkKernelTuningApplied() bool {
	data, err := os.ReadFile("/proc/sys/net/ipv4/tcp_syncookies")
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(data)) == "1"
}

func initSQLite(path string) (*sql.DB, error) {
	_ = os.MkdirAll(filepath.Dir(path), 0700)
	db, err := sql.Open("sqlite3", path+"?_journal_mode=WAL&_synchronous=NORMAL&_busy_timeout=5000")
	if err != nil {
		return nil, err
	}
	_, err = db.Exec(`
		CREATE TABLE IF NOT EXISTS telemetry_1s (
			ts INTEGER PRIMARY KEY,
			rx_pps INTEGER NOT NULL,
			pass_pps INTEGER NOT NULL,
			drop_pps INTEGER NOT NULL,
			payload TEXT NOT NULL
		);
		CREATE TABLE IF NOT EXISTS attack_events (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ts INTEGER NOT NULL,
			vector TEXT NOT NULL,
			drop_pps INTEGER NOT NULL,
			autoban_pps INTEGER NOT NULL,
			rx_pps INTEGER NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_attack_ts ON attack_events(ts DESC);
		CREATE TABLE IF NOT EXISTS hub_sync_frames (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ts INTEGER NOT NULL,
			payload TEXT NOT NULL
		);
		CREATE TABLE IF NOT EXISTS hub_sync_audits (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ts INTEGER NOT NULL,
			payload TEXT NOT NULL
		);
	`)
	return db, err
}

func syncCloudflareCIDRs(allowMap *ebpf.Map) error {
	if allowMap == nil {
		return nil
	}
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Get(CloudflareV4URL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	role := uint8(1) // ALLOW_ADMIN_FULL so Cloudflare proxy edges are never auto-banned
	count := 0
	for _, line := range strings.Split(string(body), "\n") {
		cidr := strings.TrimSpace(line)
		if cidr == "" || strings.HasPrefix(cidr, "#") {
			continue
		}
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil || ipNet.IP.To4() == nil {
			continue
		}
		ones, _ := ipNet.Mask.Size()
		var key [8]byte
		binary.LittleEndian.PutUint32(key[0:4], uint32(ones))
		copy(key[4:8], ipNet.IP.To4())
		if err := allowMap.Put(key, role); err == nil {
			count++
		}
	}
	log.Printf("[Cloudflare] Synced %d proxy IPv4 CIDRs into allow_v4", count)
	return nil
}

func detectSSHPort() uint16 {
	out, err := exec.Command("ss", "-tlpnH").Output()
	if err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if !strings.Contains(line, "sshd") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 4 {
				if idx := strings.LastIndex(fields[3], ":"); idx != -1 {
					if p, err := strconv.Atoi(fields[3][idx+1:]); err == nil && p > 0 && p < 65536 {
						return uint16(p)
					}
				}
			}
		}
	}
	return 22
}

func ensureAllowedPorts(portsMap *ebpf.Map) {
	if portsMap == nil {
		return
	}
	val := uint8(1)
	for _, p := range []uint16{detectSSHPort(), 80, 443} {
		var key [4]byte
		binary.LittleEndian.PutUint16(key[0:2], p)
		key[2] = 6 // IPPROTO_TCP
		_ = portsMap.Put(key, val)
	}
}

func readPerCPUStat(statsMap *ebpf.Map, idx uint32) uint64 {
	var vals []struct {
		Packets uint64
		Bytes   uint64
	}
	if err := statsMap.Lookup(idx, &vals); err != nil {
		return 0
	}
	var sum uint64
	for _, v := range vals {
		sum += v.Packets
	}
	return sum
}

func readActiveBans(blMap *ebpf.Map, limit int) []BanEntry {
	bans := make([]BanEntry, 0)
	if blMap == nil {
		return bans
	}
	var key [4]byte
	var val struct {
		ExpiresNs uint64
		Drops     uint64
		Reason    uint32
		Pad       uint32
	}
	iter := blMap.Iterate()
	for iter.Next(&key, &val) {
		bans = append(bans, BanEntry{
			IP:          net.IP(key[:]).String(),
			Reason:      val.Reason,
			ReasonLabel: banReasonLabel(val.Reason),
			Drops:       val.Drops,
		})
		if len(bans) >= limit {
			break
		}
	}
	return bans
}

func scanListeningSockets() []string {
	out, err := exec.Command("ss", "-tulpnH").Output()
	if err != nil {
		return []string{}
	}
	ports := make([]string, 0)
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 5 {
			ports = append(ports, fields[0]+":"+fields[4])
		}
	}
	return ports
}

func checkXDPAttached(iface string) bool {
	out, err := exec.Command("ip", "link", "show", "dev", iface).Output()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "xdp")
}

func checkTCAttached(iface string) bool {
	out, err := exec.Command("tc", "filter", "show", "dev", iface, "egress").Output()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "tc_egress_track") || strings.Contains(string(out), "bpf")
}

func dominantVector(pps map[string]uint64) string {
	vectors := []struct {
		key   string
		label string
	}{
		{"syn_limit_drop", "SYN Flood"},
		{"udp_limit_drop", "UDP Flood"},
		{"icmp_limit_drop", "ICMP Flood"},
		{"malformed_drop", "Malformed / Bogon"},
		{"blacklist_drop", "Blacklisted Attacker"},
		{"closed_port_drop", "Closed-Port Scan"},
		{"global_cap_drop", "Global PPS Cap"},
	}
	bestLabel := "Mixed Drops"
	var bestVal uint64
	for _, v := range vectors {
		if pps[v.key] > bestVal {
			bestVal = pps[v.key]
			bestLabel = v.label
		}
	}
	return bestLabel
}

func recentAttacks(db *sql.DB) []AttackEvent {
	events := make([]AttackEvent, 0)
	rows, err := db.Query("SELECT ts, vector, drop_pps, autoban_pps, rx_pps FROM attack_events ORDER BY id DESC LIMIT 20")
	if err != nil {
		return events
	}
	defer rows.Close()
	for rows.Next() {
		var ev AttackEvent
		if err := rows.Scan(&ev.Timestamp, &ev.Vector, &ev.DropPPS, &ev.AutobansPPS, &ev.RxPPS); err == nil {
			events = append(events, ev)
		}
	}
	return events
}

var (
	resMu      sync.Mutex
	prevCPUTot uint64
	prevCPUIdl uint64
	prevNetRx  uint64
	prevNetTx  uint64
	prevResAt  time.Time
)

func collectNodeResources(iface string) HubNodeResources {
	var res HubNodeResources
	var cpuTot, cpuIdl uint64
	if raw, err := os.ReadFile("/proc/stat"); err == nil {
		line := strings.SplitN(string(raw), "\n", 2)[0]
		fields := strings.Fields(line)
		if len(fields) >= 5 {
			for i, f := range fields[1:] {
				if v, err := strconv.ParseUint(f, 10, 64); err == nil {
					cpuTot += v
					if i == 3 || i == 4 {
						cpuIdl += v
					}
				}
			}
		}
	}
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		var totalKb, availKb uint64
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			v, _ := strconv.ParseUint(fields[1], 10, 64)
			if fields[0] == "MemTotal:" {
				totalKb = v
			} else if fields[0] == "MemAvailable:" {
				availKb = v
			}
		}
		res.MemoryTotalBytes = totalKb * 1024
		if totalKb >= availKb {
			res.MemoryUsedBytes = (totalKb - availKb) * 1024
		}
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err == nil {
		res.DiskTotalBytes = st.Blocks * uint64(st.Bsize)
		if st.Blocks >= st.Bavail {
			res.DiskUsedBytes = (st.Blocks - st.Bavail) * uint64(st.Bsize)
		}
	}
	var netRx, netTx uint64
	if b, err := os.ReadFile("/sys/class/net/" + iface + "/statistics/rx_bytes"); err == nil {
		netRx, _ = strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	}
	if b, err := os.ReadFile("/sys/class/net/" + iface + "/statistics/tx_bytes"); err == nil {
		netTx, _ = strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	}

	now := time.Now()
	resMu.Lock()
	if !prevResAt.IsZero() {
		dt := now.Sub(prevResAt).Seconds()
		if dt < 0.5 {
			dt = 0.5
		}
		if cpuTot > prevCPUTot {
			dTot := float64(cpuTot - prevCPUTot)
			dIdl := float64(cpuIdl - prevCPUIdl)
			res.CPUPercent = (1.0 - (dIdl / dTot)) * 100.0
			if res.CPUPercent < 0 {
				res.CPUPercent = 0
			} else if res.CPUPercent > 100 {
				res.CPUPercent = 100
			}
		}
		if netRx >= prevNetRx {
			res.NetInBps = float64(netRx-prevNetRx) / dt
		}
		if netTx >= prevNetTx {
			res.NetOutBps = float64(netTx-prevNetTx) / dt
		}
	}
	prevCPUTot, prevCPUIdl, prevNetRx, prevNetTx, prevResAt = cpuTot, cpuIdl, netRx, netTx, now
	resMu.Unlock()
	return res
}

func enqueueHubFrame(db *sql.DB, snap TrackerSnapshot) {
	kernelTuned := checkKernelTuningApplied()
	resMetrics := collectNodeResources(snap.Iface)
	bans := make([]HubBanEntry, 0, len(snap.ActiveBans))
	for _, b := range snap.ActiveBans {
		reason := b.ReasonLabel
		if reason == "" {
			reason = banReasonLabel(b.Reason)
		}
		bans = append(bans, HubBanEntry{
			IP:     b.IP,
			Reason: reason,
			Drops:  b.Drops,
		})
	}
	totalPass := snap.Totals["pass"] + snap.Totals["allowlist_pass"] + snap.Totals["udp_flow_pass"]
	totalDrop := snap.Totals["malformed_drop"] + snap.Totals["blacklist_drop"] +
		snap.Totals["closed_port_drop"] + snap.Totals["syn_limit_drop"] +
		snap.Totals["udp_limit_drop"] + snap.Totals["icmp_limit_drop"] + snap.Totals["global_cap_drop"]
	frame := HubIngestFrame{
		Timestamp:           snap.Timestamp,
		CPUCores:            snap.CPUCores,
		XDPAttached:         snap.XDPAttached,
		TCAttached:          snap.TCAttached,
		KernelTuningApplied: kernelTuned,
		Resources:           resMetrics,
		Stats: HubIngestStats{
			TotalRx:        snap.Totals["total_rx"],
			TotalPass:      totalPass,
			TotalDrop:      totalDrop,
			RxPps:          snap.PPS["total_rx"],
			PassPps:        snap.PPS["total_pass"],
			DropPps:        snap.PPS["total_drop"],
			SynDrop:        snap.Totals["syn_limit_drop"],
			UdpDrop:        snap.Totals["udp_limit_drop"],
			IcmpDrop:       snap.Totals["icmp_limit_drop"],
			MalformedDrop:  snap.Totals["malformed_drop"],
			BlacklistDrop:  snap.Totals["blacklist_drop"],
			ClosedPortDrop: snap.Totals["closed_port_drop"],
			AutobanEvents:  snap.Totals["autoban_events"],
		},
		ActiveBans: bans,
	}
	raw, err := json.Marshal(frame)
	if err != nil {
		return
	}
	_, _ = db.Exec("INSERT INTO hub_sync_frames (ts, payload) VALUES (?, ?)", snap.Timestamp, string(raw))
	_, _ = db.Exec("DELETE FROM hub_sync_frames WHERE id NOT IN (SELECT id FROM hub_sync_frames ORDER BY id DESC LIMIT 2000)")
}

func enqueueHubAudit(db *sql.DB, audit HubIngestAudit) {
	raw, err := json.Marshal(audit)
	if err != nil {
		return
	}
	_, _ = db.Exec("INSERT INTO hub_sync_audits (ts, payload) VALUES (?, ?)", audit.Timestamp, string(raw))
	_, _ = db.Exec("DELETE FROM hub_sync_audits WHERE id NOT IN (SELECT id FROM hub_sync_audits ORDER BY id DESC LIMIT 2000)")
}

func flushHubBatch(db *sql.DB, cfg HubConfig, client *http.Client) error {
	now := time.Now().Unix()

	type queuedRow struct {
		id      int64
		ts      int64
		payload string
	}

	readQueue := func(table string, limit int) ([]queuedRow, error) {
		rows, err := db.Query(fmt.Sprintf("SELECT id, ts, payload FROM %s ORDER BY id ASC LIMIT %d", table, limit))
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []queuedRow
		for rows.Next() {
			var r queuedRow
			if err := rows.Scan(&r.id, &r.ts, &r.payload); err == nil {
				out = append(out, r)
			}
		}
		return out, nil
	}

	frameRows, err := readQueue("hub_sync_frames", 50)
	if err != nil {
		return err
	}
	auditRows, err := readQueue("hub_sync_audits", 100)
	if err != nil {
		return err
	}
	if len(frameRows) == 0 && len(auditRows) == 0 {
		return nil
	}

	payload := HubIngestPayload{
		Frames:    make([]HubIngestFrame, 0, len(frameRows)),
		AuditLogs: make([]HubIngestAudit, 0, len(auditRows)),
	}
	for _, row := range frameRows {
		var f HubIngestFrame
		if err := json.Unmarshal([]byte(row.payload), &f); err == nil {
			if now-row.ts > 8 {
				f.BufferedOffline = true
			}
			payload.Frames = append(payload.Frames, f)
		}
	}
	for _, row := range auditRows {
		var a HubIngestAudit
		if err := json.Unmarshal([]byte(row.payload), &a); err == nil {
			if now-row.ts > 8 {
				a.BufferedOffline = true
			}
			payload.AuditLogs = append(payload.AuditLogs, a)
		}
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, cfg.HubURL+"/api/v1/ddos/ingest", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cfg.APIKey)

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("hub ingest returned HTTP %d", resp.StatusCode)
	}

	if len(frameRows) > 0 {
		_, _ = db.Exec("DELETE FROM hub_sync_frames WHERE id <= ?", frameRows[len(frameRows)-1].id)
	}
	if len(auditRows) > 0 {
		_, _ = db.Exec("DELETE FROM hub_sync_audits WHERE id <= ?", auditRows[len(auditRows)-1].id)
	}
	return nil
}

func runHubSyncLoop(db *sql.DB) {
	client := &http.Client{Timeout: 8 * time.Second}
	backoff := 3 * time.Second
	var wasDisconnected bool

	for {
		cfg := loadHubConfig()
		if cfg.HubURL == "" || cfg.APIKey == "" {
			time.Sleep(10 * time.Second)
			continue
		}
		err := flushHubBatch(db, cfg, client)
		if err != nil {
			if !wasDisconnected {
				log.Printf("[HubSync] Hub unreachable (%v); buffering telemetry locally in SQLite WAL", err)
				wasDisconnected = true
			}
			time.Sleep(backoff)
			if backoff < 30*time.Second {
				backoff *= 2
			}
		} else {
			if wasDisconnected {
				log.Printf("[HubSync] Connectivity restored; offline SQLite audit buffer synchronized")
				enqueueHubAudit(db, HubIngestAudit{
					Timestamp:       time.Now().Unix(),
					EventType:       "sync",
					Vector:          "Offline Buffer Sync",
					BufferedOffline: true,
					Message:         "Connectivity restored; replayed offline-buffered telemetry and audit logs.",
				})
				wasDisconnected = false
			}
			backoff = 3 * time.Second
			time.Sleep(3 * time.Second)
		}
	}
}

func main() {
	cfg := loadHubConfig()
	iface := defaultIface()
	db, err := initSQLite(cfg.DBPath)
	if err != nil {
		log.Fatalf("sqlite init failed: %v", err)
	}
	defer db.Close()

	go runHubSyncLoop(db)

	statsMap, err := ebpf.LoadPinnedMap(PinRoot+"/stats", nil)
	if err != nil {
		log.Fatalf("failed loading pinned stats map: %v", err)
	}
	allowMap, _ := ebpf.LoadPinnedMap(PinRoot+"/allow_v4", nil)
	portsMap, _ := ebpf.LoadPinnedMap(PinRoot+"/allowed_ports", nil)
	blMap, _ := ebpf.LoadPinnedMap(PinRoot+"/blacklist_v4", nil)

	ensureAllowedPorts(portsMap)
	_ = syncCloudflareCIDRs(allowMap)

	var prev map[string]uint64
	ticker := time.NewTicker(1 * time.Second)
	cfTicker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()
	defer cfTicker.Stop()

	go func() {
		for {
			select {
			case <-cfTicker.C:
				_ = syncCloudflareCIDRs(allowMap)
			case t := <-ticker.C:
				totals := make(map[string]uint64)
				for idx, name := range statKeys {
					totals[name] = readPerCPUStat(statsMap, idx)
				}
				pps := make(map[string]uint64)
				if prev != nil {
					for _, name := range statKeys {
						if totals[name] >= prev[name] {
							pps[name] = totals[name] - prev[name]
						}
					}
				}
				prev = totals

				dropPPS := pps["malformed_drop"] + pps["blacklist_drop"] + pps["closed_port_drop"] +
					pps["syn_limit_drop"] + pps["udp_limit_drop"] + pps["icmp_limit_drop"] + pps["global_cap_drop"]
				passPPS := pps["pass"] + pps["allowlist_pass"] + pps["udp_flow_pass"]
				pps["total_drop"] = dropPPS
				pps["total_pass"] = passPPS

				if dropPPS > 0 || pps["autoban_events"] > 0 {
					vec := dominantVector(pps)
					_, _ = db.Exec(
						"INSERT INTO attack_events (ts, vector, drop_pps, autoban_pps, rx_pps) VALUES (?, ?, ?, ?, ?)",
						t.Unix(), vec, dropPPS, pps["autoban_events"], pps["total_rx"],
					)
					evType := "attack"
					if pps["autoban_events"] > 0 {
						evType = "autoban"
					}
					enqueueHubAudit(db, HubIngestAudit{
						Timestamp:    t.Unix(),
						EventType:    evType,
						Vector:       vec,
						RxPps:        pps["total_rx"],
						DropPps:      dropPPS,
						AutobanCount: pps["autoban_events"],
						Message:      fmt.Sprintf("%s detected (%d drop/s across %d rx/s)", vec, dropPPS, pps["total_rx"]),
					})
				}

				hp := HistoryPoint{
					Timestamp: t.Unix(),
					RxPPS:     pps["total_rx"],
					PassPPS:   passPPS,
					DropPPS:   dropPPS,
				}
				mu.Lock()
				history = append(history, hp)
				if len(history) > 60 {
					history = history[len(history)-60:]
				}
				histCopy := append([]HistoryPoint(nil), history...)
				snap := TrackerSnapshot{
					Iface:         iface,
					Timestamp:     t.Unix(),
					CPUCores:      runtime.NumCPU(),
					XDPAttached:   checkXDPAttached(iface),
					TCAttached:    checkTCAttached(iface),
					Totals:        totals,
					PPS:           pps,
					ActiveBans:    readActiveBans(blMap, 50),
					RecentAttacks: recentAttacks(db),
					History:       histCopy,
					OpenPorts:     scanListeningSockets(),
				}
				latest = snap
				mu.Unlock()

				raw, _ := json.Marshal(snap)
				_, _ = db.Exec(
					"INSERT OR REPLACE INTO telemetry_1s (ts, rx_pps, pass_pps, drop_pps, payload) VALUES (?, ?, ?, ?, ?)",
					t.Unix(), pps["total_rx"], passPPS, dropPPS, string(raw),
				)
				if t.Unix()%2 == 0 {
					enqueueHubFrame(db, snap)
				}
				_, _ = db.Exec("DELETE FROM telemetry_1s WHERE ts < ?", t.Unix()-86400)
			}
		}
	}()

	http.HandleFunc("/api/ddos/stats", func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		snap := latest
		mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(snap)
	})

	http.HandleFunc("/api/ddos/health", func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		ok := latest.XDPAttached
		ifaceName := latest.Iface
		mu.RUnlock()
		curCfg := loadHubConfig()
		var pendingFrames, pendingAudits int
		_ = db.QueryRow("SELECT COUNT(*) FROM hub_sync_frames").Scan(&pendingFrames)
		_ = db.QueryRow("SELECT COUNT(*) FROM hub_sync_audits").Scan(&pendingAudits)
		w.Header().Set("Content-Type", "application/json")
		if !ok {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":              map[bool]string{true: "ok", false: "degraded"}[ok],
			"xdp_attached":        ok,
			"iface":               ifaceName,
			"hub_configured":      curCfg.HubURL != "" && curCfg.APIKey != "",
			"pending_sync_frames": pendingFrames,
			"pending_sync_audits": pendingAudits,
		})
	})

	http.HandleFunc("/ddos", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, dashboardHTML)
	})

	log.Printf("Shirudo DDoS Tracker listening on %s (iface=%s)", ListenAddr, iface)
	log.Fatal(http.ListenAndServe(ListenAddr, nil))
}

const dashboardHTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <link rel="icon" href="/avelixcloud-logo.svg" />
  <title>AvelixCloud • DDoS Attack Tracker</title>
  <style>
    :root { --bg: #f8fafc; --card: #ffffff; --border: #e2e8f0; --text: #0f172a; --muted: #64748b; --brand: #13715b; --brand-soft: #ecfdf5; --danger: #dc2626; --warn: #d97706; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); }
    .wrap { max-width: 1200px; margin: 0 auto; padding: 24px; }
    .hdr { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px 20px; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 20px; }
    .brand { display: flex; align-items: center; gap: 12px; }
    .brand img { width: 34px; height: 34px; }
    .brand h1 { font-size: 17px; margin: 0; font-weight: 600; }
    .brand p { font-size: 12px; color: var(--muted); margin: 2px 0 0; }
    .actions { display: flex; align-items: center; gap: 10px; }
    .pill { font-size: 12px; padding: 5px 10px; border-radius: 999px; border: 1px solid var(--border); background: var(--brand-soft); color: var(--brand); font-weight: 600; }
    .pill.off { background: #fef2f2; color: var(--danger); border-color: #fecaca; }
    .btn { text-decoration: none; font-size: 13px; padding: 7px 12px; border-radius: 8px; border: 1px solid var(--border); background: var(--card); color: var(--text); font-weight: 500; }
    .btn:hover { background: #f1f5f9; }
    .grid4 { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; margin-bottom: 20px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }
    .label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); font-weight: 600; }
    .val { font-size: 26px; font-weight: 700; margin-top: 6px; }
    .sub { font-size: 12px; color: var(--muted); margin-top: 4px; }
    .green { color: var(--brand); }
    .red { color: var(--danger); }
    .amber { color: var(--warn); }
    .grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 16px; margin-bottom: 16px; }
    h2 { font-size: 14px; margin: 0 0 12px; font-weight: 600; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { text-align: left; padding: 8px 6px; border-bottom: 1px solid #f1f5f9; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    th { color: var(--muted); font-family: inherit; font-weight: 600; }
    .empty { color: var(--muted); font-size: 12px; padding: 8px 0; }
  </style>
</head>
<body>
  <div class="wrap">
    <header class="hdr">
      <div class="brand">
        <img src="/avelixcloud-logo.svg" alt="AvelixCloud" />
        <div>
          <h1>AvelixCloud • DDoS Attack Tracker</h1>
          <p>eBPF/XDP + TC Egress Kernel Shield • Owned by Kartik</p>
        </div>
      </div>
      <div class="actions">
        <span id="xdpBadge" class="pill">Checking XDP...</span>
        <span id="tcBadge" class="pill">Checking TC...</span>
        <a class="btn" href="/">← Back to AvelixCloud</a>
      </div>
    </header>

    <div class="grid4">
      <div class="card"><div class="label">Live RX PPS</div><div id="rxPps" class="val">0</div><div id="rxTotal" class="sub">Total: 0 pkts</div></div>
      <div class="card"><div class="label">Clean Passed PPS</div><div id="passPps" class="val green">0</div><div id="passTotal" class="sub">Total: 0 pkts</div></div>
      <div class="card"><div class="label">XDP Dropped PPS</div><div id="dropPps" class="val red">0</div><div id="dropTotal" class="sub">Total: 0 pkts</div></div>
      <div class="card"><div class="label">Active Kernel Bans</div><div id="banCount" class="val amber">0</div><div id="autobanTotal" class="sub">Auto-ban events: 0</div></div>
    </div>

    <div class="grid2">
      <div class="card">
        <h2>Drop Breakdown by Attack Vector (Live PPS / Total)</h2>
        <table>
          <thead><tr><th>Vector</th><th>Live PPS</th><th>Cumulative Drops</th></tr></thead>
          <tbody id="vectorsBody"></tbody>
        </table>
      </div>
      <div class="card">
        <h2>Active Kernel Blacklist (blacklist_v4)</h2>
        <table>
          <thead><tr><th>Attacker IP</th><th>Reason</th><th>Drops</th></tr></thead>
          <tbody id="bansBody"></tbody>
        </table>
      </div>
    </div>

    <div class="grid2">
      <div class="card">
        <h2>Recent DDoS Attack Events (SQLite Log)</h2>
        <table>
          <thead><tr><th>Time (UTC)</th><th>Vector</th><th>Drop PPS</th><th>RX PPS</th></tr></thead>
          <tbody id="attacksBody"></tbody>
        </table>
      </div>
      <div class="card">
        <h2>Listening Sockets (ss -tulpn)</h2>
        <table>
          <thead><tr><th>Socket</th></tr></thead>
          <tbody id="portsBody"></tbody>
        </table>
      </div>
    </div>
  </div>
  <script>
    const fmt = (n) => Number(n || 0).toLocaleString();
    async function refresh() {
      try {
        const res = await fetch('/api/ddos/stats', { cache: 'no-store' });
        if (!res.ok) return;
        const d = await res.json();
        const t = d.totals || {};
        const p = d.pps || {};
        const xdpEl = document.getElementById('xdpBadge');
        xdpEl.textContent = d.xdp_attached ? 'XDP ACTIVE (' + d.iface + ')' : 'XDP DETACHED';
        xdpEl.className = 'pill' + (d.xdp_attached ? '' : ' off');
        const tcEl = document.getElementById('tcBadge');
        tcEl.textContent = d.tc_attached ? 'TC EGRESS ACTIVE' : 'TC INACTIVE';
        tcEl.className = 'pill' + (d.tc_attached ? '' : ' off');

        document.getElementById('rxPps').textContent = fmt(p.total_rx);
        document.getElementById('rxTotal').textContent = 'Total: ' + fmt(t.total_rx) + ' pkts';
        document.getElementById('passPps').textContent = fmt(p.total_pass);
        document.getElementById('passTotal').textContent = 'Total: ' + fmt((t.pass || 0) + (t.allowlist_pass || 0) + (t.udp_flow_pass || 0)) + ' pkts';
        document.getElementById('dropPps').textContent = fmt(p.total_drop);
        const totalDrops = (t.malformed_drop||0)+(t.blacklist_drop||0)+(t.closed_port_drop||0)+(t.syn_limit_drop||0)+(t.udp_limit_drop||0)+(t.icmp_limit_drop||0)+(t.global_cap_drop||0);
        document.getElementById('dropTotal').textContent = 'Total: ' + fmt(totalDrops) + ' pkts';
        const bans = d.active_bans || [];
        document.getElementById('banCount').textContent = fmt(bans.length);
        document.getElementById('autobanTotal').textContent = 'Auto-ban events: ' + fmt(t.autoban_events);

        const rows = [
          ['SYN Flood', 'syn_limit_drop'],
          ['UDP Flood', 'udp_limit_drop'],
          ['ICMP Flood', 'icmp_limit_drop'],
          ['Malformed / Bogon', 'malformed_drop'],
          ['Blacklist Drop', 'blacklist_drop'],
          ['Closed Port', 'closed_port_drop'],
          ['Global Cap', 'global_cap_drop']
        ];
        document.getElementById('vectorsBody').innerHTML = rows.map(([label, k]) =>
          '<tr><td>' + label + '</td><td>' + fmt(p[k]) + '/s</td><td>' + fmt(t[k]) + '</td></tr>'
        ).join('');

        document.getElementById('bansBody').innerHTML = bans.length
          ? bans.map(b => '<tr><td class="red">' + b.ip + '</td><td>' + b.reason_label + '</td><td>' + fmt(b.drops) + '</td></tr>').join('')
          : '<tr><td colspan="3" class="empty">No active attacker IPs banned</td></tr>';

        const attacks = d.recent_attacks || [];
        document.getElementById('attacksBody').innerHTML = attacks.length
          ? attacks.map(a => '<tr><td>' + new Date(a.timestamp * 1000).toISOString().slice(11,19) + '</td><td>' + a.vector + '</td><td class="red">' + fmt(a.drop_pps) + '/s</td><td>' + fmt(a.rx_pps) + '/s</td></tr>').join('')
          : '<tr><td colspan="4" class="empty">No attack bursts recorded yet</td></tr>';

        const ports = d.open_ports || [];
        document.getElementById('portsBody').innerHTML = ports.length
          ? ports.slice(0, 15).map(s => '<tr><td>' + s + '</td></tr>').join('')
          : '<tr><td class="empty">No sockets reported</td></tr>';
      } catch (_) {}
    }
    refresh();
    setInterval(refresh, 1000);
  </script>
</body>
</html>
`
