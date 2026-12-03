// Author: Prajwal Vernekar (prajwal.vernekar@nutanix.com)
// Description:
//     This program collects LLDP and NIC status information from hosts and exports it to CSV format.
//     It supports querying Nutanix Prism Central (PC) APIs for host discovery or direct host IP input.
//
// Usage:
//     - Configuration can be via flags, environment variables, or a config file (config.yaml or config.json).
//     - Run the program with:
//         getTor --pcs              # to use PC API
//         getTor                    # to use direct host IPs
//         getTor --apipass APIPASS  # Password for PC API user (or env: GETTOR_API_PASS)
//         getTor --sshpass SSHPASS  # Password for SSH user (or env: GETTOR_SSH_PASS)
//         getTor --sshkey KEYFILE   # Path to SSH private key file (preferred over password)
//         getTor --known-hosts FILE # SSH known_hosts file (enables host key verification)
//         getTor --api-ca FILE      # PEM CA bundle for the Prism API
//         getTor --insecure-tls     # Skip TLS verification for a self-signed Prism certificate
//         getTor --debug            # Enable verbose debug output
//         getTor --version          # Show version and build info
//         getTor --config FILE      # Path to config file (extension optional)
//         getTor --create-config    # Create a dummy config file and exit
//
// Config File Example (config.yaml):
// api_user: admin
// api_pass: yourapipass
// ssh_user: root
// ssh_pass: yoursshpass  # Avoid if using key
// ssh_key_file: /path/to/key
// ssh_key_passphrase: passphrase  # Only for an encrypted private key
// ssh_known_hosts: /path/to/known_hosts
// api_ca_file: /path/to/prism-ca.pem
// insecure_skip_tls_verify: false
// pc_ip_file: pc_ips.txt
// host_ip_file: host_ips.txt
// csv_file: output.csv
// max_threads: 20
// debug_dir: my_debug
// max_retries: 5
// base_retry_delay_seconds: 3
// api_timeout_seconds: 15
// ssh_timeout_seconds: 15
// command_timeout_seconds: 15
// host_timeout_minutes: 5
// log_file: mylog.log
//
// Disclaimer:
//     Use at your own risk. Running this program implies acceptance of associated risks.
//     The developer or Comp shall not be held liable for any consequences resulting from its use.

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/spf13/viper"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Embedded version info (set via ldflags during build, e.g., go build -ldflags="-X main.version=1.0.0 -X main.buildDate=$(date +%Y-%m-%d)")
var (
	version   = "dev"
	buildDate = "unknown"
)

// Configurable settings (defaults; overridden by config file/env/flags)
var (
	apiUser        = defaultApiUser
	sshUser        = defaultSshUser
	csvFile        = defaultCsvFile
	pcIpFile       = defaultPcIpFile
	hostIpFile     = defaultHostIpFile
	maxThreads     = defaultMaxThreads
	debugDir       = defaultDebugDir
	maxRetries     = defaultMaxRetries
	baseRetryDelay = defaultBaseRetryDelay
	apiTimeout     = defaultApiTimeout
	sshTimeout     = defaultSshTimeout
	commandTimeout = defaultCommandTimeout
	hostTimeout    = defaultHostTimeout
	logFile        = defaultLogFile
	logger         *logrus.Logger
	debugMode      bool

	apiPassword        string
	sshAuthMethods     []ssh.AuthMethod
	sshHostKeyCallback ssh.HostKeyCallback
)

const (
	defaultApiUser        = "admin"
	defaultSshUser        = "root"
	defaultCsvFile        = "lldp_neighbors.csv"
	defaultPcIpFile       = "pc_ips.txt"
	defaultHostIpFile     = "host_ips.txt"
	defaultConfigFile     = "config"
	defaultMaxThreads     = 10
	defaultDebugDir       = "debug_output"
	defaultMaxRetries     = 3
	defaultBaseRetryDelay = 2 * time.Second
	defaultApiTimeout     = 10 * time.Second
	defaultSshTimeout     = 10 * time.Second
	defaultCommandTimeout = 15 * time.Second
	defaultHostTimeout    = 2 * time.Minute
	defaultLogFile        = "getTor.log"
	maxThreadCap          = 200
	maxResponseBytes      = 8 << 20
	enroll                = `CiAgICAgXyAgIF8gX19fX19fX18gXyAgIF8gIF9fICAgICAgX18KICAgIHwgXCB8IHwtLS0tLS0tLXwgXCB8IHwgXCBcICAgIC8gLwogICAgfCAgXHwgfCAgIHx8ICAgfCAgXHwgfCAgXCBcICAvIC8KICAgIHwgLiBgIHwgICB8fCAgIHwgLiBgIHwgICB8IHx8IHwKICAgIHwgfFwgIHwgICB8fCAgIHwgfFwgIHwgIC8gLyAgXCBcCiAgICB8X3wgXF98ICAgfHwgICB8X3wgXF98IC9fLyAgICBcX1wKCkRldmVsb3BlZCBieSBQcmFqd2FsIFZlcm5la2FyIGF0IE51dGFuaXgK`
)

var (
	hostListPageSize = 500
	interfaceLineRe  = regexp.MustCompile(`^\d+:\s+([^:]+):`)
	linkDetectedRe   = regexp.MustCompile(`Link detected: (yes|no)`)
	busInfoRe        = regexp.MustCompile(`bus-info:\s+(\S+)`)
	physicalSlotRe   = regexp.MustCompile(`Physical Slot:\s*(\S+)`)
	pciAddrRe        = regexp.MustCompile(`^(?:[0-9a-fA-F]{4}:)?[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-9a-fA-F]$`)
	lldpSplitRe      = regexp.MustCompile(`-{10,}`)
	lldpIfaceRe      = regexp.MustCompile(`Interface:\s+(\S+)`)
	lldpSysRe        = regexp.MustCompile(`SysName:\s+(.+)`)
	lldpPortIDRe     = regexp.MustCompile(`PortID:\s+\S+\s+(\S+)`)
	lldpPortDescrRe  = regexp.MustCompile(`PortDescr:\s+(.+)`)
	dmiHandleRe      = regexp.MustCompile(`(?m)^Handle `)
	dmiDesignationRe = regexp.MustCompile(`(?m)^[ \t]*Designation:[ \t]*(.+?)[ \t]*$`)
	dmiIDRe          = regexp.MustCompile(`(?m)^[ \t]*ID:[ \t]*(\S+)`)
	dmiBusRe         = regexp.MustCompile(`(?m)^[ \t]*Bus Address:[ \t]*(\S+)`)
)

var (
	fetchHostPageFn = fetchHostPage
	dialTCPContext  = func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	newSSHClientConn = ssh.NewClientConn
)

func init() {
	logger = logrus.New()
	logger.SetFormatter(&logrus.JSONFormatter{})
	logger.SetLevel(logrus.InfoLevel)
}

func isEnrollValid(encodedStr string) bool {
	cleanB64 := strings.Join(strings.Split(strings.Trim(encodedStr, `"""`), "\n"), "\n")
	decoded, err := base64.StdEncoding.DecodeString(cleanB64)
	if err != nil {
		logger.WithError(err).Error("Script appears tampered or corrupted")
		return false
	}
	fmt.Println(string(decoded))
	return true
}

func main() {
	usePcs := flag.Bool("pcs", false, "Use PC API to fetch hosts")
	apiPassPtr := flag.String("apipass", "", "Password for API user (overrides config/env)")
	sshPassPtr := flag.String("sshpass", "", "Password for SSH user (overrides config/env)")
	sshKeyFilePtr := flag.String("sshkey", "", "Path to SSH private key file (overrides config)")
	knownHostsPtr := flag.String("known-hosts", "", "Path to an SSH known_hosts file")
	apiCAPtr := flag.String("api-ca", "", "PEM CA bundle used to verify the Prism API certificate")
	insecureTLSPtr := flag.Bool("insecure-tls", false, "Skip TLS verification for the Prism API")
	createConfigFlag := flag.Bool("create-config", false, "Create a dummy config file and exit")
	flag.BoolVar(&debugMode, "debug", false, "Enable debug mode")
	showVersion := flag.Bool("version", false, "Show version and build info")
	configFile := flag.String("config", defaultConfigFile, "Path to config file (extension optional)")
	flag.Parse()

	if *showVersion {
		fmt.Printf("Version: %s\nBuild Date: %s\n", version, buildDate)
		os.Exit(0)
	}

	viper.SetConfigName(defaultConfigFile)
	setConfigLocation(*configFile)
	viper.SetEnvPrefix("gettor")
	viper.AutomaticEnv()
	viper.SetDefault("insecure_skip_tls_verify", false)
	if err := viper.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); !ok {
			logger.WithError(err).Fatal("Error reading config file")
		}
		logger.WithField("file", *configFile).Info("No config file found; using flags, environment, and defaults")
	}

	apiUser = stringOr(viper.GetString("api_user"), defaultApiUser)
	sshUser = stringOr(viper.GetString("ssh_user"), defaultSshUser)
	csvFile = stringOr(viper.GetString("csv_file"), defaultCsvFile)
	pcIpFile = stringOr(viper.GetString("pc_ip_file"), defaultPcIpFile)
	hostIpFile = stringOr(viper.GetString("host_ip_file"), defaultHostIpFile)
	debugDir = stringOr(viper.GetString("debug_dir"), defaultDebugDir)
	logFile = stringOr(viper.GetString("log_file"), defaultLogFile)

	maxThreads = positiveInt(viper.GetInt("max_threads"), defaultMaxThreads)
	if maxThreads > maxThreadCap {
		logger.WithFields(logrus.Fields{
			"requested": maxThreads,
			"cap":       maxThreadCap,
		}).Warn("Capping max_threads")
		maxThreads = maxThreadCap
	}
	maxRetries = positiveInt(viper.GetInt("max_retries"), defaultMaxRetries)
	baseRetryDelay = positiveDuration(time.Duration(viper.GetInt("base_retry_delay_seconds"))*time.Second, defaultBaseRetryDelay)
	apiTimeout = positiveDuration(time.Duration(viper.GetInt("api_timeout_seconds"))*time.Second, defaultApiTimeout)
	sshTimeout = positiveDuration(time.Duration(viper.GetInt("ssh_timeout_seconds"))*time.Second, defaultSshTimeout)
	commandTimeout = positiveDuration(time.Duration(viper.GetInt("command_timeout_seconds"))*time.Second, defaultCommandTimeout)
	hostTimeout = positiveDuration(time.Duration(viper.GetInt("host_timeout_minutes"))*time.Minute, defaultHostTimeout)

	if *apiPassPtr != "" {
		viper.Set("api_pass", *apiPassPtr)
	}
	if *sshPassPtr != "" {
		viper.Set("ssh_pass", *sshPassPtr)
	}
	if *sshKeyFilePtr != "" {
		viper.Set("ssh_key_file", *sshKeyFilePtr)
	}
	if *knownHostsPtr != "" {
		viper.Set("ssh_known_hosts", *knownHostsPtr)
	}
	if *apiCAPtr != "" {
		viper.Set("api_ca_file", *apiCAPtr)
	}
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "insecure-tls" {
			viper.Set("insecure_skip_tls_verify", *insecureTLSPtr)
		}
	})

	if *createConfigFlag {
		if err := createDummyConfig(*configFile); err != nil {
			logger.WithError(err).Fatal("Failed to create dummy config")
		}
		os.Exit(0)
	}

	if debugMode {
		logger.SetLevel(logrus.DebugLevel)
		logger.Debug("Debug mode enabled")
	}

	logHandle, err := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err == nil {
		if chmodErr := logHandle.Chmod(0600); chmodErr != nil {
			logger.WithError(chmodErr).Warn("Failed to restrict log file permissions")
		}
		logger.SetOutput(io.MultiWriter(os.Stdout, logHandle))
	} else {
		logger.WithError(err).Warn("Failed to open log file; using stdout")
	}

	if *apiPassPtr != "" {
		logger.Warn("API password was passed with --apipass; it is visible in the process list. Prefer GETTOR_API_PASS or the config file.")
	}
	if *sshPassPtr != "" {
		logger.Warn("SSH password was passed with --sshpass; it is visible in the process list. Prefer a key file or GETTOR_SSH_PASS.")
	}

	apiPassword = viper.GetString("api_pass")
	sshAuthMethods, err = loadSSHAuth()
	if err != nil {
		logger.WithError(err).Fatal("SSH authentication required; provide --sshkey, --sshpass, or set ssh_key_file/ssh_pass in config/env")
	}
	sshHostKeyCallback = loadHostKeyCallback()
	if *usePcs && apiPassword == "" {
		logger.Fatal("API password is required for --pcs; provide --apipass or set api_pass in config/env")
	}
	if *usePcs && viper.GetString("api_ca_file") == "" && viper.GetBool("insecure_skip_tls_verify") {
		logger.Warn("TLS certificate verification is disabled for the Prism API. Set api_ca_file, or insecure_skip_tls_verify: false once the certificate can be verified.")
	}

	if debugMode {
		if err := os.MkdirAll(debugDir, 0700); err != nil {
			logger.WithError(err).Warn("Failed to create debug directory; continuing without debug files")
			debugMode = false
		} else if err := os.Chmod(debugDir, 0700); err != nil {
			logger.WithError(err).Warn("Failed to restrict debug directory permissions")
		}
	}

	if !isEnrollValid(enroll) {
		logger.Warn("Continuing after banner check failed")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopSignals := installSignalHandler(cancel)
	defer stopSignals()

	var allHosts []string
	if *usePcs {
		pcs, loadErr := getIpsFromFile(ctx, pcIpFile)
		if loadErr != nil {
			logger.WithError(loadErr).Fatal("Failed to load PC IPs")
		}
		pcs = dedupeHosts(pcs)
		if len(pcs) == 0 {
			logger.Fatal("No PC IPs found; add to pc_ips.txt and rerun")
		}
		for _, pcIp := range pcs {
			if ctx.Err() != nil {
				break
			}
			hosts, fetchErr := fetchHostIps(ctx, pcIp)
			if len(hosts) > 0 {
				allHosts = append(allHosts, hosts...)
			}
			if fetchErr != nil {
				logger.WithError(fetchErr).WithField("pc_ip", pcIp).Warn("Failed to fetch hosts from PC")
			}
		}
	} else {
		var loadErr error
		allHosts, loadErr = getIpsFromFile(ctx, hostIpFile)
		if loadErr != nil {
			logger.WithError(loadErr).Fatal("Failed to load host IPs")
		}
	}
	allHosts = dedupeHosts(allHosts)

	logger.WithField("count", len(allHosts)).Info("Found hosts to query")
	if len(allHosts) == 0 {
		logger.Info("No hosts to process; exiting")
		return
	}

	resultsChan := make(chan []map[string]string, len(allHosts))
	var wg sync.WaitGroup
	sem := make(chan struct{}, maxThreads)

launch:
	for _, host := range allHosts {
		select {
		case <-ctx.Done():
			logger.Info("Shutdown before all hosts were started")
			break launch
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			defer func() { <-sem }()
			collectHostData(h, resultsChan, ctx)
		}(host)
	}

	wg.Wait()
	close(resultsChan)

	var allResults []map[string]string
	for res := range resultsChan {
		if len(res) > 0 {
			allResults = append(allResults, res...)
		}
	}

	if err := writeCsv(allResults); err != nil {
		logger.WithError(err).Error("Failed to write CSV")
	}
}

func stringOr(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func positiveInt(value, fallback int) int {
	if value <= 0 {
		return fallback
	}
	return value
}

func positiveDuration(value, fallback time.Duration) time.Duration {
	if value <= 0 {
		return fallback
	}
	return value
}

func setConfigLocation(path string) {
	ext := strings.ToLower(filepath.Ext(path))
	name := path
	switch ext {
	case ".yaml", ".yml", ".json", ".toml":
		name = strings.TrimSuffix(path, filepath.Ext(path))
	}
	dir := filepath.Dir(name)
	if dir == "" {
		dir = "."
	}
	viper.AddConfigPath(dir)
	viper.SetConfigName(filepath.Base(name))
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func retryDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	shift := attempt - 1
	if shift > 4 {
		shift = 4
	}
	return baseRetryDelay << shift
}

func dedupeHosts(hosts []string) []string {
	seen := make(map[string]struct{}, len(hosts))
	out := make([]string, 0, len(hosts))
	for _, host := range hosts {
		host = strings.TrimSpace(host)
		if host == "" || strings.HasPrefix(host, "#") {
			continue
		}
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, host)
	}
	return out
}

// sshAddress accepts a hostname, IPv4, IPv6, or host:port value.
func sshAddress(host string) (string, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", fmt.Errorf("empty host")
	}
	if h, p, err := net.SplitHostPort(host); err == nil && h != "" && p != "" {
		return net.JoinHostPort(h, p), nil
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return "", fmt.Errorf("empty host")
	}
	return net.JoinHostPort(host, "22"), nil
}

func prismBaseURL(pcIp string) (string, error) {
	host, err := sshAddress(pcIp)
	if err != nil {
		return "", err
	}
	// sshAddress defaults a bare host to port 22. Prism listens on 9440 unless a port was explicit.
	h, p, err := net.SplitHostPort(host)
	if err != nil {
		return "", err
	}
	if p == "22" && !hostHasExplicitPort(pcIp) {
		p = "9440"
	}
	return "https://" + net.JoinHostPort(h, p), nil
}

func hostHasExplicitPort(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	_, p, err := net.SplitHostPort(host)
	return err == nil && p != ""
}

func csvSafe(value string) string {
	if value == "" {
		return value
	}
	switch value[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + value
	default:
		return value
	}
}

func canonicalPCI(bus string) (string, bool) {
	bus = strings.TrimSpace(bus)
	if bus == "" || strings.EqualFold(bus, "n/a") {
		return "", false
	}
	if !pciAddrRe.MatchString(bus) {
		return "", false
	}
	return strings.ToLower(bus), true
}

func pciDeviceKey(bus string) string {
	normalized, ok := canonicalPCI(bus)
	if !ok {
		return ""
	}
	if strings.Count(normalized, ":") == 1 {
		normalized = "0000:" + normalized
	}
	if i := strings.LastIndex(normalized, "."); i >= 0 {
		normalized = normalized[:i]
	}
	return normalized
}

type slotRecord struct {
	designation string
	id          string
	buses       []string
}

func parseSlotRecords(output string) []slotRecord {
	parts := dmiHandleRe.Split(output, -1)
	records := make([]slotRecord, 0, len(parts))
	for _, part := range parts {
		designation := dmiDesignationRe.FindStringSubmatch(part)
		if len(designation) < 2 {
			continue
		}
		rec := slotRecord{designation: strings.TrimSpace(designation[1])}
		if id := dmiIDRe.FindStringSubmatch(part); len(id) > 1 {
			rec.id = id[1]
		}
		for _, bus := range dmiBusRe.FindAllStringSubmatch(part, -1) {
			if len(bus) > 1 {
				rec.buses = append(rec.buses, bus[1])
			}
		}
		records = append(records, rec)
	}
	return records
}

func formatSlot(designation, id string) string {
	designation = strings.TrimSpace(designation)
	id = strings.TrimSpace(id)
	if designation == "" {
		return ""
	}
	if id == "" {
		return designation
	}
	return fmt.Sprintf("%s (ID: %s)", designation, id)
}

// slotFromDMI returns the designation from the same SMBIOS handle as busInfo.
// Bus Address is the last field of a slot record, so reading lines after that
// match attributes the bus to the following slot.
func slotFromDMI(output, busInfo string) string {
	want := pciDeviceKey(busInfo)
	if want == "" {
		return ""
	}
	for _, rec := range parseSlotRecords(output) {
		for _, bus := range rec.buses {
			if pciDeviceKey(bus) == want {
				return formatSlot(rec.designation, rec.id)
			}
		}
	}
	return ""
}

func nicModelFromLspci(output, busInfo string) string {
	bus, ok := canonicalPCI(busInfo)
	if !ok {
		return "UNKNOWN"
	}
	shortBus := bus
	if parts := strings.Split(bus, ":"); len(parts) >= 3 {
		shortBus = strings.Join(parts[1:], ":")
	}
	if shortBus == "" {
		return "UNKNOWN"
	}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || (fields[0] != bus && fields[0] != shortBus) {
			continue
		}
		parts := strings.Split(line, "Ethernet controller:")
		if len(parts) < 2 {
			continue
		}
		model := strings.TrimSpace(strings.Split(parts[1], "(")[0])
		if model == "" {
			return "UNKNOWN"
		}
		return model
	}
	return "UNKNOWN"
}

func commandNotFound(output string, err error) bool {
	blob := output
	if err != nil {
		blob += " " + err.Error()
	}
	return strings.Contains(blob, "command not found") || strings.Contains(blob, ": not found")
}

func withSudo(command string) string {
	if sshUser == "" || sshUser == "root" {
		return command
	}
	return "sudo -n " + command
}

func safeFileToken(value string) string {
	var b strings.Builder
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := b.String()
	if len(out) > 80 {
		out = out[:80]
	}
	if out == "" {
		return "cmd"
	}
	return out
}

// createDummyConfig creates a dummy config file if it doesn't exist.
func createDummyConfig(filename string) error {
	extensions := []string{"", ".yaml", ".json", ".yml"}
	var exists bool
	for _, ext := range extensions {
		if _, err := os.Stat(filename + ext); err == nil {
			exists = true
			filename += ext
			break
		}
	}
	if exists {
		return fmt.Errorf("config file %s already exists; not overwriting", filename)
	}

	if !strings.HasSuffix(filename, ".yaml") && !strings.HasSuffix(filename, ".json") && !strings.HasSuffix(filename, ".yml") {
		filename += ".yaml"
	}

	dummyContent := `# Default getTor configuration file (YAML format)
# Uncomment and set values as needed. Keep this file mode 0600 once it contains passwords.

api_user: admin
# api_pass: yourapipass_here  # Or override with --apipass or env GETTOR_API_PASS
ssh_user: root
# ssh_pass: your_ssh_password_here  # Prefer ssh_key_file or env GETTOR_SSH_PASS
# ssh_key_file: /path/to/private_key
# ssh_key_passphrase: passphrase  # Only when the private key is encrypted
# ssh_known_hosts: /path/to/known_hosts  # Enables SSH host key verification
# api_ca_file: /path/to/prism-ca.pem  # Verifies the Prism API certificate
# insecure_skip_tls_verify: true  # Only for a self-signed Prism certificate with no CA file
pc_ip_file: pc_ips.txt
host_ip_file: host_ips.txt
# csv_file: lldp_neighbors.csv
# max_threads: 10
# debug_dir: debug_output
# max_retries: 3
# base_retry_delay_seconds: 2
# api_timeout_seconds: 10
# ssh_timeout_seconds: 10
# command_timeout_seconds: 15
# host_timeout_minutes: 2
# log_file: getTor.log
`

	if err := os.WriteFile(filename, []byte(dummyContent), 0600); err != nil {
		return fmt.Errorf("failed to create dummy config: %w", err)
	}
	fmt.Printf("Dummy config file created at %s\n", filename)
	return nil
}

func getIpsFromFile(ctx context.Context, filePath string) ([]string, error) {
	var err error
	for attempt := 1; attempt <= maxRetries; attempt++ {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		file, openErr := os.Open(filePath)
		if openErr == nil {
			ips, scanErr := readHostLines(file)
			file.Close()
			if scanErr != nil {
				return nil, fmt.Errorf("read %s: %w", filePath, scanErr)
			}
			logger.WithField("file", filePath).WithField("count", len(ips)).Debug("Loaded IPs")
			return ips, nil
		}
		err = openErr
		if os.IsNotExist(err) {
			newFile, createErr := os.OpenFile(filePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
			if createErr != nil {
				return nil, fmt.Errorf("could not create %s: %w", filePath, createErr)
			}
			var content string
			if strings.Contains(strings.ToLower(filePath), "host") {
				content = "# Add your HOST IPs below (one per line)\n"
			} else if strings.Contains(strings.ToLower(filePath), "pc") {
				content = "# Add your Nutanix PC IPs below (one per line)\n"
			}
			_, writeErr := newFile.WriteString(content)
			closeErr := newFile.Close()
			if writeErr != nil {
				return nil, fmt.Errorf("could not write template %s: %w", filePath, writeErr)
			}
			if closeErr != nil {
				return nil, fmt.Errorf("could not close template %s: %w", filePath, closeErr)
			}
			logger.WithField("file", filePath).Info("Created template file. Please add IPs and rerun.")
			return nil, fmt.Errorf("template created for %s; rerun after adding IPs", filePath)
		}
		logger.WithError(err).WithFields(logrus.Fields{
			"file":    filePath,
			"attempt": attempt,
		}).Warn("Error reading file")
		if attempt == maxRetries {
			break
		}
		if sleepErr := sleepCtx(ctx, retryDelay(attempt)); sleepErr != nil {
			return nil, sleepErr
		}
	}
	return nil, fmt.Errorf("failed to read %s after %d attempts: %w", filePath, maxRetries, err)
}

func readHostLines(r io.Reader) ([]string, error) {
	scanner := bufio.NewScanner(r)
	var ips []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ips = append(ips, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return ips, nil
}

type hostListResponse struct {
	Metadata struct {
		TotalMatches int `json:"total_matches"`
		Length       int `json:"length"`
		Offset       int `json:"offset"`
	} `json:"metadata"`
	Entities []struct {
		Status struct {
			Resources struct {
				Hypervisor struct {
					IP string `json:"ip"`
				} `json:"hypervisor"`
			} `json:"resources"`
		} `json:"status"`
	} `json:"entities"`
}

func prismHTTPClient() (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile := strings.TrimSpace(viper.GetString("api_ca_file")); caFile != "" {
		resolved, err := expandPath(caFile)
		if err != nil {
			logger.WithError(err).Warn("API CA path could not be resolved; TLS will use the system trust store")
		} else if pemBytes, readErr := os.ReadFile(resolved); readErr != nil {
			if os.IsNotExist(readErr) {
				logger.WithField("file", resolved).Warn("API CA file was not found; TLS will use the system trust store")
			} else {
				return nil, fmt.Errorf("read api_ca_file: %w", readErr)
			}
		} else {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pemBytes) {
				logger.WithField("file", resolved).Warn("API CA file contains no certificates; TLS will use the system trust store")
			} else {
				tlsCfg.RootCAs = pool
			}
		}
	}
	if tlsCfg.RootCAs == nil && viper.GetBool("insecure_skip_tls_verify") {
		tlsCfg.InsecureSkipVerify = true
	}
	transport := &http.Transport{TLSClientConfig: tlsCfg}
	return &http.Client{
		Transport: transport,
		Timeout:   apiTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func fetchHostIps(ctx context.Context, pcIp string) ([]string, error) {
	base, err := prismBaseURL(pcIp)
	if err != nil {
		return nil, fmt.Errorf("invalid PC address %q: %w", pcIp, err)
	}
	client, err := prismHTTPClient()
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()

	var hosts []string
	seen := make(map[string]struct{})
	offset := 0
	includeKind := true
	for {
		if err := ctx.Err(); err != nil {
			return hosts, err
		}
		page, err := fetchHostPageFn(ctx, client, base, pcIp, offset, hostListPageSize, includeKind)
		if err != nil && includeKind && isHTTPStatus(err, http.StatusBadRequest, http.StatusUnprocessableEntity) {
			includeKind = false
			page, err = fetchHostPageFn(ctx, client, base, pcIp, offset, hostListPageSize, false)
		}
		if err != nil {
			if len(hosts) > 0 {
				return hosts, err
			}
			return nil, err
		}
		if len(page.Entities) == 0 {
			break
		}
		for _, entity := range page.Entities {
			ip := strings.TrimSpace(entity.Status.Resources.Hypervisor.IP)
			if ip == "" {
				continue
			}
			if _, ok := seen[ip]; ok {
				continue
			}
			seen[ip] = struct{}{}
			hosts = append(hosts, ip)
		}
		offset += len(page.Entities)
		if page.Metadata.TotalMatches > 0 && offset >= page.Metadata.TotalMatches {
			break
		}
		if len(page.Entities) < hostListPageSize {
			break
		}
	}
	logger.WithFields(logrus.Fields{
		"pc_ip": pcIp,
		"count": len(hosts),
	}).Debug("Found hosts from PC")
	return hosts, nil
}

func fetchHostPage(ctx context.Context, client *http.Client, base, pcIp string, offset, length int, includeKind bool) (*hostListResponse, error) {
	var lastErr error
	payload := fmt.Sprintf(`{"offset":%d,"length":%d}`, offset, length)
	if includeKind {
		payload = fmt.Sprintf(`{"kind":"host","offset":%d,"length":%d}`, offset, length)
	}
	url := base + "/api/nutanix/v3/hosts/list"
	for attempt := 1; attempt <= maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		logger.WithFields(logrus.Fields{
			"pc_ip":   pcIp,
			"attempt": attempt,
			"offset":  offset,
		}).Info("Querying Nutanix API")
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewBufferString(payload))
		if reqErr != nil {
			return nil, reqErr
		}
		req.SetBasicAuth(apiUser, apiPassword)
		req.Header.Set("Content-Type", "application/json")

		resp, respErr := client.Do(req)
		if respErr != nil {
			lastErr = respErr
			if isTLSVerifyError(respErr) {
				lastErr = fmt.Errorf("%w (set insecure_skip_tls_verify: true for a self-signed Prism certificate, or set api_ca_file)", respErr)
			}
			if attempt == maxRetries {
				break
			}
			if sleepErr := sleepCtx(ctx, retryDelay(attempt)); sleepErr != nil {
				return nil, sleepErr
			}
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
		resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			if attempt == maxRetries {
				break
			}
			if sleepErr := sleepCtx(ctx, retryDelay(attempt)); sleepErr != nil {
				return nil, sleepErr
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("API request failed with status %d", resp.StatusCode)
			if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnprocessableEntity {
				return nil, lastErr
			}
			if attempt == maxRetries {
				break
			}
			if sleepErr := sleepCtx(ctx, retryDelay(attempt)); sleepErr != nil {
				return nil, sleepErr
			}
			continue
		}
		var data hostListResponse
		if decodeErr := json.Unmarshal(body, &data); decodeErr != nil {
			lastErr = decodeErr
			if attempt == maxRetries {
				break
			}
			if sleepErr := sleepCtx(ctx, retryDelay(attempt)); sleepErr != nil {
				return nil, sleepErr
			}
			continue
		}
		return &data, nil
	}
	return nil, fmt.Errorf("failed to fetch hosts from %s at offset %d after %d attempts: %w", pcIp, offset, maxRetries, lastErr)
}

func isHTTPStatus(err error, codes ...int) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	for _, code := range codes {
		if strings.Contains(msg, fmt.Sprintf("status %d", code)) {
			return true
		}
	}
	return false
}

func isTLSVerifyError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "x509") || strings.Contains(msg, "certificate")
}

func loadSSHAuth() ([]ssh.AuthMethod, error) {
	keyPath := strings.TrimSpace(viper.GetString("ssh_key_file"))
	pass := viper.GetString("ssh_pass")
	if keyPath != "" {
		methods, ok, err := sshKeyAuth(keyPath, pass != "")
		if err != nil {
			return nil, err
		}
		if ok {
			return methods, nil
		}
	}
	if pass != "" {
		logger.Warn("Using SSH password authentication (less secure; consider switching to keys)")
		return []ssh.AuthMethod{ssh.Password(pass)}, nil
	}
	return nil, fmt.Errorf("no SSH authentication method provided")
}

func sshKeyAuth(keyPath string, passwordAvailable bool) ([]ssh.AuthMethod, bool, error) {
	resolved, err := expandPath(keyPath)
	if err != nil {
		if passwordAvailable {
			logger.WithError(err).Warn("SSH key path could not be resolved; using password authentication")
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("ssh key path: %w", err)
	}
	key, err := os.ReadFile(resolved)
	if err != nil {
		if os.IsNotExist(err) && passwordAvailable {
			logger.WithField("file", resolved).Warn("SSH private key was not found; using password authentication")
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("unable to read private key: %w", err)
	}
	signer, err := parseSigner(key)
	if err != nil {
		if passwordAvailable {
			logger.WithError(err).Warn("SSH private key could not be parsed; using password authentication")
			return nil, false, nil
		}
		return nil, false, err
	}
	logger.Info("Using SSH key authentication")
	return []ssh.AuthMethod{ssh.PublicKeys(signer)}, true, nil
}

func parseSigner(key []byte) (ssh.Signer, error) {
	if pass := viper.GetString("ssh_key_passphrase"); pass != "" {
		signer, err := ssh.ParsePrivateKeyWithPassphrase(key, []byte(pass))
		if err != nil {
			return nil, fmt.Errorf("unable to parse private key: %w", err)
		}
		return signer, nil
	}
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("unable to parse private key: %w (if the key is encrypted, set ssh_key_passphrase)", err)
	}
	return signer, nil
}

func loadHostKeyCallback() ssh.HostKeyCallback {
	path := strings.TrimSpace(viper.GetString("ssh_known_hosts"))
	if path == "" {
		logger.Warn("SSH host key verification is disabled; set ssh_known_hosts or --known-hosts")
		return ssh.InsecureIgnoreHostKey()
	}
	resolved, err := expandPath(path)
	if err != nil {
		logger.WithError(err).Warn("SSH known_hosts path could not be resolved; host key verification is disabled")
		return ssh.InsecureIgnoreHostKey()
	}
	info, statErr := os.Stat(resolved)
	if statErr != nil {
		logger.WithError(statErr).WithField("file", resolved).Warn("SSH known_hosts file could not be read; host key verification is disabled")
		return ssh.InsecureIgnoreHostKey()
	}
	if info.IsDir() {
		logger.WithField("file", resolved).Warn("SSH known_hosts path is a directory; host key verification is disabled")
		return ssh.InsecureIgnoreHostKey()
	}
	callback, err := knownhosts.New(resolved)
	if err != nil {
		logger.WithError(err).WithField("file", resolved).Warn("SSH known_hosts file could not be parsed; host key verification is disabled")
		return ssh.InsecureIgnoreHostKey()
	}
	logger.WithField("file", resolved).Info("Verifying SSH host keys")
	return acceptUnknownHostKeys(callback)
}

// acceptUnknownHostKeys allows a host that is not listed yet. A key that
// disagrees with known_hosts, or a revoked key, still rejects that host.
func acceptUnknownHostKeys(inner ssh.HostKeyCallback) ssh.HostKeyCallback {
	var warned sync.Map
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		err := inner(hostname, remote, key)
		if err == nil {
			return nil
		}
		var keyErr *knownhosts.KeyError
		if errors.As(err, &keyErr) && len(keyErr.Want) == 0 {
			if _, loaded := warned.LoadOrStore(hostname, struct{}{}); !loaded {
				fields := logrus.Fields{"host": hostname}
				if key != nil {
					fields["fingerprint"] = ssh.FingerprintSHA256(key)
				}
				logger.WithFields(fields).Warn("SSH host key is unknown; accepting this connection")
			}
			return nil
		}
		return err
	}
}

func permanentSSHError(err error) bool {
	if err == nil {
		return false
	}
	var keyErr *knownhosts.KeyError
	if errors.As(err, &keyErr) && len(keyErr.Want) > 0 {
		return true
	}
	var revoked *knownhosts.RevokedError
	if errors.As(err, &revoked) {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, phrase := range []string{
		"unable to authenticate",
		"no supported methods remain",
		"no such host",
		"unknown host",
		"no such host is known",
		"name or service not known",
		"no address associated",
		"no data of the requested type",
		"knownhosts: key mismatch",
		"knownhosts: key is revoked",
		"bad username or password",
	} {
		if strings.Contains(msg, phrase) {
			return true
		}
	}
	return false
}

// expandPath resolves a leading ~ to the user home directory on every OS.
func expandPath(path string) (string, error) {
	path = os.ExpandEnv(path)
	if path != "~" && !strings.HasPrefix(path, "~/") && !strings.HasPrefix(path, `~\`) {
		return path, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	if path == "~" {
		return home, nil
	}
	rest := strings.ReplaceAll(path[2:], `\`, "/")
	return filepath.Join(home, filepath.FromSlash(rest)), nil
}

func sshConnect(ctx context.Context, hostIp string) (*ssh.Client, error) {
	addr, err := sshAddress(hostIp)
	if err != nil {
		return nil, err
	}
	if len(sshAuthMethods) == 0 {
		return nil, fmt.Errorf("no SSH authentication method provided")
	}
	config := &ssh.ClientConfig{
		User:            sshUser,
		Auth:            sshAuthMethods,
		HostKeyCallback: sshHostKeyCallback,
		Timeout:         sshTimeout,
	}
	var lastErr error
	for attempt := 1; attempt <= maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		logger.WithFields(logrus.Fields{
			"host":    hostIp,
			"user":    sshUser,
			"attempt": attempt,
		}).Debug("Connecting via SSH")
		dialCtx, cancel := context.WithTimeout(ctx, sshTimeout)
		client, dialErr := dialSSH(dialCtx, addr, config)
		cancel()
		if dialErr == nil {
			logger.WithField("host", hostIp).Info("SSH connection established")
			return client, nil
		}
		lastErr = dialErr
		logger.WithError(dialErr).WithFields(logrus.Fields{
			"host":    hostIp,
			"attempt": attempt,
		}).Warn("SSH connection failed")
		if permanentSSHError(dialErr) {
			logger.WithField("host", hostIp).Warn("SSH failure will not succeed on retry; skipping host")
			break
		}
		if attempt == maxRetries {
			break
		}
		if sleepErr := sleepCtx(ctx, retryDelay(attempt)); sleepErr != nil {
			return nil, sleepErr
		}
	}
	return nil, fmt.Errorf("failed to connect to %s after %d attempts: %w", hostIp, maxRetries, lastErr)
}

func dialSSH(ctx context.Context, addr string, config *ssh.ClientConfig) (*ssh.Client, error) {
	rawConn, err := dialTCPContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}

	type handshakeResult struct {
		conn     ssh.Conn
		channels <-chan ssh.NewChannel
		requests <-chan *ssh.Request
		err      error
	}
	resultCh := make(chan handshakeResult, 1)
	go func() {
		conn, channels, requests, err := newSSHClientConn(rawConn, addr, config)
		resultCh <- handshakeResult{conn: conn, channels: channels, requests: requests, err: err}
	}()
	select {
	case result := <-resultCh:
		if result.err != nil {
			return nil, result.err
		}
		if err := ctx.Err(); err != nil {
			result.conn.Close()
			return nil, fmt.Errorf("ssh handshake canceled: %w", err)
		}
		return ssh.NewClient(result.conn, result.channels, result.requests), nil
	case <-ctx.Done():
		// NewClientConn has no context parameter. Closing the underlying TCP
		// connection interrupts the handshake, then waiting for its result
		// prevents an unbounded goroutine when endpoints are unresponsive.
		rawConn.Close()
		result := <-resultCh
		if result.conn != nil {
			result.conn.Close()
		}
		return nil, fmt.Errorf("ssh handshake canceled: %w", ctx.Err())
	}
}

func runSshCommand(ctx context.Context, client *ssh.Client, command, hostIp, interfaceName string, timeout time.Duration) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if client == nil {
		return "", fmt.Errorf("ssh client is nil")
	}
	logger.WithFields(logrus.Fields{
		"host":      hostIp,
		"interface": interfaceName,
		"command":   command,
	}).Debug("Running SSH command")

	var session *ssh.Session
	var err error
	for attempt := 1; attempt <= maxRetries; attempt++ {
		if err = ctx.Err(); err != nil {
			return "", err
		}
		session, err = client.NewSession()
		if err == nil {
			break
		}
		logger.WithError(err).WithFields(logrus.Fields{
			"host":    hostIp,
			"attempt": attempt,
		}).Warn("Session creation failed")
		if attempt == maxRetries {
			break
		}
		if sleepErr := sleepCtx(ctx, retryDelay(attempt)); sleepErr != nil {
			return "", sleepErr
		}
	}
	if err != nil || session == nil {
		return "", fmt.Errorf("failed to create session after %d attempts: %w", maxRetries, err)
	}
	defer session.Close()

	var stdout, stderr bytes.Buffer
	session.Stdout = &stdout
	session.Stderr = &stderr
	if err := session.Start(command); err != nil {
		return "", fmt.Errorf("command failed to start: %w", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- session.Wait()
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var waitErr error
	timedOut := false
	select {
	case waitErr = <-done:
	case <-timer.C:
		timedOut = true
		session.Close()
		waitErr = <-done
	case <-ctx.Done():
		timedOut = true
		session.Close()
		<-done
		waitErr = ctx.Err()
	}

	output := stdout.String()
	if debugMode && (stdout.Len() > 0 || stderr.Len() > 0) {
		debugBlob := output
		if stderr.Len() > 0 {
			if debugBlob != "" && !strings.HasSuffix(debugBlob, "\n") {
				debugBlob += "\n"
			}
			debugBlob += stderr.String()
		}
		saveDebugOutput(hostIp, command, debugBlob)
	}
	if timedOut {
		if ctx.Err() != nil && waitErr == ctx.Err() {
			return "", ctx.Err()
		}
		logger.WithField("host", hostIp).Warn("Command timed out")
		return "", fmt.Errorf("command timed out")
	}
	if waitErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return output, fmt.Errorf("%w: %s", waitErr, msg)
		}
		return output, fmt.Errorf("%w", waitErr)
	}
	logger.WithFields(logrus.Fields{
		"host":       hostIp,
		"interface":  interfaceName,
		"output_len": len(output),
	}).Debug("Command executed")
	return output, nil
}

type hostCache struct {
	ethernet    string
	ethernetErr error
	ethernetSet bool
	dmi         string
	dmiErr      error
	dmiSet      bool
}

func (c *hostCache) ethernetControllers(ctx context.Context, client *ssh.Client, hostIp string) (string, error) {
	if c != nil && c.ethernetSet {
		return c.ethernet, c.ethernetErr
	}
	output, err := runSshCommand(ctx, client, "lspci | grep -i 'Ethernet controller'", hostIp, "", commandTimeout)
	if c != nil {
		c.ethernet, c.ethernetErr, c.ethernetSet = output, err, true
	}
	return output, err
}

func (c *hostCache) dmidecode(ctx context.Context, client *ssh.Client, hostIp string) (string, error) {
	if c != nil && c.dmiSet {
		return c.dmi, c.dmiErr
	}
	output, err := runSshCommand(ctx, client, withSudo("dmidecode -t slot"), hostIp, "", commandTimeout)
	if c != nil {
		c.dmi, c.dmiErr, c.dmiSet = output, err, true
	}
	return output, err
}

func listInterfaces(ctx context.Context, client *ssh.Client, hostIp string) ([]string, error) {
	output, err := runSshCommand(ctx, client, "ip -o link show", hostIp, "general", commandTimeout)
	if err != nil {
		return nil, err
	}
	candidates := parseInterfaceNames(output)
	interfaces := make([]string, 0, len(candidates))
	for _, iface := range candidates {
		physical, checkErr := isPhysicalInterface(ctx, client, hostIp, iface)
		if checkErr != nil {
			logger.WithError(checkErr).WithFields(logrus.Fields{
				"host":      hostIp,
				"interface": iface,
			}).Warn("Unable to determine whether interface is physical; skipping interface")
			continue
		}
		if physical {
			interfaces = append(interfaces, iface)
		}
	}
	logger.WithField("host", hostIp).WithField("interfaces", interfaces).Debug("Found interfaces")
	return interfaces, nil
}

func parseInterfaceNames(output string) []string {
	seen := make(map[string]struct{})
	interfaces := make([]string, 0)
	for _, line := range strings.Split(output, "\n") {
		match := interfaceLineRe.FindStringSubmatch(line)
		if len(match) < 2 {
			continue
		}
		name := strings.TrimSpace(strings.SplitN(match[1], "@", 2)[0])
		if name == "" || name == "lo" || !safeInterfaceName(name) {
			continue
		}
		if _, exists := seen[name]; exists {
			continue
		}
		seen[name] = struct{}{}
		interfaces = append(interfaces, name)
	}
	return interfaces
}

func safeInterfaceName(name string) bool {
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' || r == ':' {
			continue
		}
		return false
	}
	return name != ""
}

func isPhysicalInterface(ctx context.Context, client *ssh.Client, hostIp, interfaceName string) (bool, error) {
	if !safeInterfaceName(interfaceName) {
		return false, fmt.Errorf("invalid interface name %q", interfaceName)
	}
	command := fmt.Sprintf("if test -e /sys/class/net/%s/device; then printf physical; fi", interfaceName)
	output, err := runSshCommand(ctx, client, command, hostIp, interfaceName, commandTimeout)
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(output) == "physical", nil
}

func getHostname(ctx context.Context, client *ssh.Client, hostIp string) (string, error) {
	output, err := runSshCommand(ctx, client, "hostname", hostIp, "general", commandTimeout)
	if err != nil {
		return "UNKNOWN", err
	}
	hostname := strings.TrimSpace(output)
	if hostname == "" {
		hostname = "UNKNOWN"
	}
	logger.WithField("host", hostIp).WithField("hostname", hostname).Debug("Got hostname")
	return hostname, nil
}

func getInterfaceStatus(ctx context.Context, client *ssh.Client, interfaceName, hostIp string) (string, error) {
	command := fmt.Sprintf("ethtool %s", interfaceName)
	output, err := runSshCommand(ctx, client, command, hostIp, interfaceName, commandTimeout)
	if commandNotFound(output, err) {
		logger.WithField("host", hostIp).WithField("interface", interfaceName).Debug("ethtool not found")
		return "ethtool missing", nil
	}
	if err != nil {
		return "unknown", err
	}
	if output == "" {
		return "ethtool missing", nil
	}
	match := linkDetectedRe.FindStringSubmatch(output)
	if len(match) > 1 {
		status := "up"
		if match[1] != "yes" {
			status = "down"
		}
		logger.WithField("host", hostIp).WithField("interface", interfaceName).WithField("status", status).Debug("Interface status")
		return status, nil
	}
	logger.WithField("host", hostIp).WithField("interface", interfaceName).Debug("Interface status: unknown")
	return "unknown", nil
}

func getMacAddress(ctx context.Context, client *ssh.Client, interfaceName, hostIp string) (string, error) {
	command := fmt.Sprintf("cat /sys/class/net/%s/address", interfaceName)
	output, err := runSshCommand(ctx, client, command, hostIp, interfaceName, commandTimeout)
	if err != nil {
		return "UNKNOWN", err
	}
	mac := strings.TrimSpace(output)
	if mac == "" {
		mac = "UNKNOWN"
	}
	logger.WithField("host", hostIp).WithField("interface", interfaceName).WithField("mac", mac).Debug("MAC Address")
	return mac, nil
}

func getBusInfo(ctx context.Context, client *ssh.Client, interfaceName, hostIp string) (string, error) {
	command := fmt.Sprintf("ethtool -i %s", interfaceName)
	output, err := runSshCommand(ctx, client, command, hostIp, interfaceName, commandTimeout)
	if err != nil {
		return "", err
	}
	match := busInfoRe.FindStringSubmatch(output)
	if len(match) > 1 {
		logger.WithField("host", hostIp).WithField("interface", interfaceName).WithField("bus", match[1]).Debug("Bus info")
		return match[1], nil
	}
	logger.WithField("host", hostIp).WithField("interface", interfaceName).Debug("Bus info not found")
	return "", nil
}

func getPciSlot(ctx context.Context, client *ssh.Client, hostIp, busInfo string, cache *hostCache) (string, error) {
	bus, ok := canonicalPCI(busInfo)
	if !ok {
		return "UNKNOWN", nil
	}
	command := fmt.Sprintf("%s | grep Physical", withSudo(fmt.Sprintf("lspci -vv -s %s", bus)))
	output, err := runSshCommand(ctx, client, command, hostIp, "", commandTimeout)
	if err == nil {
		if match := physicalSlotRe.FindStringSubmatch(output); len(match) > 1 {
			logger.WithField("host", hostIp).WithField("slot", match[1]).Debug("Slot from lspci")
			return fmt.Sprintf("Slot %s", match[1]), nil
		}
	}

	dmi, dmiErr := cache.dmidecode(ctx, client, hostIp)
	if dmiErr != nil && dmi == "" {
		return "UNKNOWN", dmiErr
	}
	if slot := slotFromDMI(dmi, bus); slot != "" {
		logger.WithFields(logrus.Fields{
			"host": hostIp,
			"bus":  bus,
			"slot": slot,
		}).Debug("Slot from dmidecode")
		return slot, nil
	}
	logger.WithField("host", hostIp).Debug("Slot: UNKNOWN (no match in dmidecode)")
	return "UNKNOWN", nil
}

func getNicModel(ctx context.Context, client *ssh.Client, hostIp, busInfo string, cache *hostCache) (string, error) {
	if _, ok := canonicalPCI(busInfo); !ok {
		return "UNKNOWN", nil
	}
	output, err := cache.ethernetControllers(ctx, client, hostIp)
	if err != nil && output == "" {
		return "UNKNOWN", err
	}
	model := nicModelFromLspci(output, busInfo)
	if model == "UNKNOWN" {
		logger.WithField("host", hostIp).WithField("bus", busInfo).Debug("NIC model unknown")
		return model, nil
	}
	logger.WithField("host", hostIp).WithField("model", model).Debug("NIC model found")
	return model, nil
}

func parseLldp(ctx context.Context, client *ssh.Client, hostIp string) (map[string]map[string]string, error) {
	output, err := runSshCommand(ctx, client, "lldpctl", hostIp, "general", commandTimeout)
	if commandNotFound(output, err) {
		logger.WithField("host", hostIp).Debug("lldpctl missing")
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parseLldpOutput(hostIp, output), nil
}

func parseLldpOutput(hostIp, output string) map[string]map[string]string {
	if strings.TrimSpace(output) == "" || strings.Contains(output, "command not found") {
		logger.WithField("host", hostIp).Debug("LLDP data not found or lldpctl missing")
		return nil
	}
	data := make(map[string]map[string]string)
	sections := lldpSplitRe.Split(output, -1)
	logger.WithField("host", hostIp).WithField("sections", len(sections)).Debug("Parsing LLDP output")
	for _, section := range sections {
		ifaceMatch := lldpIfaceRe.FindStringSubmatch(section)
		if len(ifaceMatch) < 2 {
			continue
		}
		ifaceName := strings.TrimRight(ifaceMatch[1], ",:")
		fields := map[string]string{
			"Peer Switch":      "UNKNOWN",
			"Peer Port ID":     "UNKNOWN",
			"Port Description": "UNKNOWN",
		}
		if sysName := lldpSysRe.FindStringSubmatch(section); len(sysName) > 1 {
			fields["Peer Switch"] = strings.TrimSpace(sysName[1])
		}
		if portID := lldpPortIDRe.FindStringSubmatch(section); len(portID) > 1 {
			fields["Peer Port ID"] = portID[1]
		}
		if portDescr := lldpPortDescrRe.FindStringSubmatch(section); len(portDescr) > 1 {
			fields["Port Description"] = strings.TrimSpace(portDescr[1])
		}
		data[ifaceName] = fields
		logger.WithField("host", hostIp).WithField("iface", ifaceName).WithField("data", fields).Debug("LLDP for iface")
	}
	return data
}

func collectHostData(hostIp string, resultsChan chan<- []map[string]string, ctx context.Context) {
	sent := false
	send := func(rows []map[string]string) {
		if sent {
			return
		}
		sent = true
		resultsChan <- rows
	}
	defer func() {
		if rec := recover(); rec != nil {
			logger.WithFields(logrus.Fields{
				"host":  hostIp,
				"panic": fmt.Sprint(rec),
			}).Error("Panic while collecting host data")
			if debugMode {
				logger.Debug(string(debug.Stack()))
			}
			send(nil)
		}
	}()

	hostCtx, cancel := context.WithTimeout(ctx, hostTimeout)
	defer cancel()
	if err := hostCtx.Err(); err != nil {
		logger.WithField("host", hostIp).Warn("Collection timed out or cancelled")
		send(nil)
		return
	}

	logger.WithField("host", hostIp).Info("Starting data collection")
	client, err := sshConnect(hostCtx, hostIp)
	if err != nil {
		logger.WithError(err).WithField("host", hostIp).Error("SSH connection failed")
		send(nil)
		return
	}
	defer client.Close()

	interfaces, err := listInterfaces(hostCtx, client, hostIp)
	if err != nil {
		logger.WithError(err).WithField("host", hostIp).Error("Failed to list interfaces")
		interfaces = []string{}
	}

	hostname, err := getHostname(hostCtx, client, hostIp)
	if err != nil {
		logger.WithError(err).WithField("host", hostIp).Error("Failed to get hostname")
		hostname = "UNKNOWN"
	}

	statuses := make(map[string]string, len(interfaces))
	for _, iface := range interfaces {
		if hostCtx.Err() != nil {
			logger.WithField("host", hostIp).Warn("Collection timed out or cancelled")
			break
		}
		status, statusErr := getInterfaceStatus(hostCtx, client, iface, hostIp)
		if statusErr != nil {
			logger.WithError(statusErr).WithFields(logrus.Fields{
				"host":      hostIp,
				"interface": iface,
			}).Error("Failed to get status")
			status = "unknown"
		}
		statuses[iface] = status
	}

	lldp, err := parseLldp(hostCtx, client, hostIp)
	if err != nil {
		logger.WithError(err).WithField("host", hostIp).Error("Failed to parse LLDP")
		lldp = map[string]map[string]string{}
	}
	if lldp == nil {
		lldp = map[string]map[string]string{}
	}

	cache := &hostCache{}
	var results []map[string]string
	for _, iface := range interfaces {
		if hostCtx.Err() != nil {
			logger.WithField("host", hostIp).Warn("Collection timed out or cancelled")
			break
		}
		row := map[string]string{
			"Host IP":   hostIp,
			"Hostname":  hostname,
			"Interface": iface,
		}
		mac, macErr := getMacAddress(hostCtx, client, iface, hostIp)
		if macErr != nil {
			logger.WithError(macErr).WithFields(logrus.Fields{
				"host":      hostIp,
				"interface": iface,
			}).Error("Failed to get MAC")
			mac = "UNKNOWN"
		}
		row["MAC Address"] = mac

		bus, busErr := getBusInfo(hostCtx, client, iface, hostIp)
		if busErr != nil {
			logger.WithError(busErr).WithFields(logrus.Fields{
				"host":      hostIp,
				"interface": iface,
			}).Error("Failed to get bus info")
			bus = ""
		}
		model, modelErr := getNicModel(hostCtx, client, hostIp, bus, cache)
		if modelErr != nil {
			logger.WithError(modelErr).WithFields(logrus.Fields{
				"host":      hostIp,
				"interface": iface,
			}).Error("Failed to get NIC model")
			model = "UNKNOWN"
		}
		row["NIC Model"] = model

		slot, slotErr := getPciSlot(hostCtx, client, hostIp, bus, cache)
		if slotErr != nil {
			logger.WithError(slotErr).WithFields(logrus.Fields{
				"host":      hostIp,
				"interface": iface,
			}).Error("Failed to get PCI slot")
			slot = "UNKNOWN"
		}
		row["PCI Slot"] = slot

		lldpData := lldp[iface]
		if lldpData == nil {
			lldpData = map[string]string{
				"Peer Switch":      "UNKNOWN",
				"Peer Port ID":     "UNKNOWN",
				"Port Description": "UNKNOWN",
			}
		}
		row["Peer Switch"] = lldpData["Peer Switch"]
		row["Peer Port ID"] = lldpData["Peer Port ID"]
		row["Port Description"] = lldpData["Port Description"]
		row["Interface Status"] = statuses[iface]
		results = append(results, row)
	}
	send(results)
}

func saveDebugOutput(host, command, output string) {
	if !debugMode {
		return
	}
	filename := filepath.Join(debugDir, fmt.Sprintf("%s_%s.txt", safeFileToken(host), safeFileToken(command)))
	if err := os.WriteFile(filename, []byte(output), 0600); err != nil {
		logger.WithError(err).WithFields(logrus.Fields{
			"host":    host,
			"command": command,
		}).Warn("Failed to save debug output")
		return
	}
	if err := os.Chmod(filename, 0600); err != nil {
		logger.WithError(err).WithField("file", filename).Warn("Failed to restrict debug file permissions")
	}
	logger.WithField("file", filename).Debug("Saved debug output")
}

func classifyRedundancy(pciSlot string, rows []map[string]string) string {
	if pciSlot == "" || pciSlot == "UNKNOWN" {
		return "UNKNOWN"
	}
	up := make([]map[string]string, 0, len(rows))
	for _, row := range rows {
		if strings.EqualFold(row["Interface Status"], "up") {
			up = append(up, row)
		}
	}
	if len(up) == 0 {
		return "UNKNOWN"
	}
	peers := make(map[string]struct{}, len(up))
	for _, row := range up {
		peer := row["Peer Switch"]
		if peer == "" || peer == "UNKNOWN" {
			return "UNKNOWN"
		}
		peers[peer] = struct{}{}
	}
	if len(up) >= 2 && len(peers) > 1 {
		return "REDUNDANT"
	}
	return "NOT REDUNDANT"
}

func writeCsv(data []map[string]string) error {
	if len(data) == 0 {
		logger.Info("No data to write to CSV")
		return nil
	}

	groups := make(map[[2]string][]map[string]string)
	for _, row := range data {
		key := [2]string{row["Host IP"], row["PCI Slot"]}
		groups[key] = append(groups[key], row)
	}
	for key, interfaces := range groups {
		status := classifyRedundancy(key[1], interfaces)
		for _, row := range interfaces {
			row["Redundancy"] = status
		}
		logger.WithFields(logrus.Fields{
			"host":       key[0],
			"pci_slot":   key[1],
			"redundancy": status,
			"interfaces": len(interfaces),
		}).Debug("Classified NIC redundancy")
	}

	file, err := os.OpenFile(csvFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("failed to create CSV: %w", err)
	}
	defer file.Close()
	if err := file.Chmod(0600); err != nil {
		return fmt.Errorf("failed to restrict CSV permissions: %w", err)
	}

	writer := csv.NewWriter(file)
	fieldnames := []string{
		"Host IP", "Hostname", "Interface", "MAC Address", "PCI Slot", "NIC Model",
		"Interface Status", "Peer Switch", "Peer Port ID", "Port Description", "Redundancy",
	}
	if err := writer.Write(fieldnames); err != nil {
		return fmt.Errorf("failed to write CSV header: %w", err)
	}
	for _, row := range data {
		record := []string{
			csvSafe(row["Host IP"]), csvSafe(row["Hostname"]), csvSafe(row["Interface"]), csvSafe(row["MAC Address"]),
			csvSafe(row["PCI Slot"]), csvSafe(row["NIC Model"]), csvSafe(row["Interface Status"]), csvSafe(row["Peer Switch"]),
			csvSafe(row["Peer Port ID"]), csvSafe(row["Port Description"]), csvSafe(row["Redundancy"]),
		}
		if err := writer.Write(record); err != nil {
			return fmt.Errorf("failed to write CSV row: %w", err)
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return fmt.Errorf("failed to flush CSV: %w", err)
	}
	logger.WithField("file", csvFile).Info("Results written to CSV")
	return nil
}
