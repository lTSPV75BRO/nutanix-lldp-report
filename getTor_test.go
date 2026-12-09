package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/viper"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestSlotFromDMIUsesTheHandleThatContainsTheBus(t *testing.T) {
	output := `
Handle 0x000A, DMI type 9, 17 bytes
System Slot Information
	Designation: Real Slot
	Type: x16 PCI Express 3 x16
	Current Usage: In Use
	ID: 2
	Characteristics:
		3.3 V is provided
	Bus Address: 0000:18:00.0

Handle 0x000B, DMI type 9, 17 bytes
System Slot Information
	Designation: Next Slot
	Current Usage: Available
	ID: 9
	Bus Address: 0000:3b:00.0
`
	if got := slotFromDMI(output, "0000:18:00.1"); got != "Real Slot (ID: 2)" {
		t.Fatalf("slot = %q, want Real Slot for the matching handle", got)
	}
	if got := slotFromDMI(output, "0000:3b:00.0"); got != "Next Slot (ID: 9)" {
		t.Fatalf("slot = %q, want Next Slot", got)
	}
	if got := slotFromDMI(output, "N/A"); got != "" {
		t.Fatalf("short bus returned %q", got)
	}
}

func TestNicModelRequiresAPCIAddress(t *testing.T) {
	output := "" +
		"18:00.0 Ethernet controller: Intel Corporation 82599ES 10-Gigabit\n" +
		"3b:00.0 Ethernet controller: Intel Corporation Ethernet Controller X550\n"
	if got := nicModelFromLspci(output, "0000:3b:00.0"); got != "Intel Corporation Ethernet Controller X550" {
		t.Fatalf("model = %q", got)
	}
	if got := nicModelFromLspci(output, ""); got != "UNKNOWN" {
		t.Fatalf("empty bus model = %q", got)
	}
	if got := nicModelFromLspci(output, "N/A"); got != "UNKNOWN" {
		t.Fatalf("N/A bus model = %q", got)
	}
}

func TestClassifyRedundancy(t *testing.T) {
	up := func(peer, status string) map[string]string {
		return map[string]string{"Interface Status": status, "Peer Switch": peer}
	}
	tests := []struct {
		name string
		slot string
		rows []map[string]string
		want string
	}{
		{name: "down pair", slot: "Slot 1", rows: []map[string]string{up("UNKNOWN", "down"), up("UNKNOWN", "down")}, want: "UNKNOWN"},
		{name: "one link", slot: "Slot 1", rows: []map[string]string{up("leaf-a", "up"), up("UNKNOWN", "down")}, want: "NOT REDUNDANT"},
		{name: "same tor", slot: "Slot 1", rows: []map[string]string{up("leaf-a", "up"), up("leaf-a", "up")}, want: "NOT REDUNDANT"},
		{name: "two tors", slot: "Slot 1", rows: []map[string]string{up("leaf-a", "up"), up("leaf-b", "up")}, want: "REDUNDANT"},
		{name: "unknown peer", slot: "Slot 1", rows: []map[string]string{up("leaf-a", "up"), up("UNKNOWN", "up")}, want: "UNKNOWN"},
		{name: "unknown slot", slot: "UNKNOWN", rows: []map[string]string{up("leaf-a", "up"), up("leaf-b", "up")}, want: "UNKNOWN"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := classifyRedundancy(tt.slot, tt.rows); got != tt.want {
				t.Fatalf("classifyRedundancy() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseLldpOutputPortIDTypes(t *testing.T) {
	output := `
-------------------------------------------------------------------------------
Interface:    eth2, via: LLDP, RID: 3, Time: 1 day
  Chassis:
    SysName:      leaf one
  Port:
    PortID:       mac 54:bf:64:e5:ec:c1
    PortDescr:    Big Cloud Fabric Switch Port ethernet5:3
-------------------------------------------------------------------------------
`
	data := parseLldpOutput("10.0.0.1", output)
	fields := data["eth2"]
	if fields == nil {
		t.Fatal("missing eth2")
	}
	if fields["Peer Switch"] != "leaf one" {
		t.Fatalf("switch = %q", fields["Peer Switch"])
	}
	if fields["Peer Port ID"] != "54:bf:64:e5:ec:c1" {
		t.Fatalf("port = %q", fields["Peer Port ID"])
	}
	if fields["Port Description"] != "Big Cloud Fabric Switch Port ethernet5:3" {
		t.Fatalf("descr = %q", fields["Port Description"])
	}
}

func TestSSHAndPrismAddresses(t *testing.T) {
	addr, err := sshAddress("10.1.1.1")
	if err != nil || addr != "10.1.1.1:22" {
		t.Fatalf("ssh address = %q, %v", addr, err)
	}
	addr, err = sshAddress("10.1.1.1:2222")
	if err != nil || addr != "10.1.1.1:2222" {
		t.Fatalf("ssh address with port = %q, %v", addr, err)
	}
	addr, err = sshAddress("::1")
	if err != nil || addr != "[::1]:22" {
		t.Fatalf("ssh ipv6 = %q, %v", addr, err)
	}
	base, err := prismBaseURL("10.1.1.1")
	if err != nil || base != "https://10.1.1.1:9440" {
		t.Fatalf("prism = %q, %v", base, err)
	}
	base, err = prismBaseURL("[fe80::1]:9441")
	if err != nil || base != "https://[fe80::1]:9441" {
		t.Fatalf("prism ipv6 = %q, %v", base, err)
	}
}

func TestWriteCsvLabelsAndFormula(t *testing.T) {
	dir := t.TempDir()
	original := csvFile
	t.Cleanup(func() { csvFile = original })
	csvFile = filepath.Join(dir, "out.csv")

	rows := []map[string]string{
		row("10.0.0.1", "eth0", "Slot 1", "down", "UNKNOWN"),
		row("10.0.0.1", "eth1", "Slot 1", "down", "UNKNOWN"),
		row("10.0.0.2", "eth0", "Slot 2", "up", "=cmd|calc"),
		row("10.0.0.2", "eth1", "Slot 2", "up", "leaf-b"),
	}
	if err := writeCsv(rows); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(csvFile)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("csv mode = %o", info.Mode().Perm())
	}
	body, err := os.ReadFile(csvFile)
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	if !strings.Contains(text, "10.0.0.1,h,eth0,aa,Slot 1,nic,down,UNKNOWN,UNKNOWN,UNKNOWN,UNKNOWN") {
		t.Fatalf("down pair not labeled UNKNOWN:\n%s", text)
	}
	if !strings.Contains(text, "'=cmd|calc") {
		t.Fatalf("formula cell was not neutralized:\n%s", text)
	}
}

func TestExpandPathHome(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	got, err := expandPath("~/.ssh/known_hosts")
	if err != nil {
		t.Fatal(err)
	}
	if got != filepath.Join(home, ".ssh", "known_hosts") {
		t.Fatalf("expandPath() = %q", got)
	}
	got, err = expandPath(`~\.ssh\known_hosts`)
	if err != nil {
		t.Fatal(err)
	}
	if got != filepath.Join(home, ".ssh", "known_hosts") {
		t.Fatalf("windows-style expandPath() = %q", got)
	}
}

func TestLoadHostKeyCallbackMissingFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "known_hosts")
	viper.Set("ssh_known_hosts", missing)
	t.Cleanup(func() { viper.Set("ssh_known_hosts", "") })

	callback := loadHostKeyCallback()
	if callback == nil {
		t.Fatal("expected a host key callback when known_hosts is missing")
	}
}

func TestAcceptUnknownHostKey(t *testing.T) {
	callback := acceptUnknownHostKeys(func(string, net.Addr, ssh.PublicKey) error {
		return &knownhosts.KeyError{}
	})
	if err := callback("10.0.0.1", nil, nil); err != nil {
		t.Fatalf("unknown host key rejected: %v", err)
	}
}

func TestRejectMismatchedHostKey(t *testing.T) {
	callback := acceptUnknownHostKeys(func(string, net.Addr, ssh.PublicKey) error {
		return &knownhosts.KeyError{Want: []knownhosts.KnownKey{{Filename: "known_hosts", Line: 1}}}
	})
	if err := callback("10.0.0.1", nil, nil); err == nil {
		t.Fatal("mismatched host key was accepted")
	}
}

func TestPermanentSSHError(t *testing.T) {
	if !permanentSSHError(errors.New("dial tcp: lookup missing.example: no such host")) {
		t.Fatal("expected unknown host to skip retries")
	}
	if !permanentSSHError(&knownhosts.KeyError{Want: []knownhosts.KnownKey{{Filename: "known_hosts"}}}) {
		t.Fatal("expected host key mismatch to skip retries")
	}
	if permanentSSHError(errors.New("dial tcp 10.0.0.1:22: connect: connection refused")) {
		t.Fatal("connection refused should be retried")
	}
}

func TestDedupeHosts(t *testing.T) {
	got := dedupeHosts([]string{" 10.0.0.1 ", "10.0.0.1", "", "# comment", "10.0.0.2"})
	if strings.Join(got, ",") != "10.0.0.1,10.0.0.2" {
		t.Fatalf("dedupe = %#v", got)
	}
}

func TestFetchHostIpsContinuesAfterDuplicateOnlyPage(t *testing.T) {
	originalFetchHostPage := fetchHostPageFn
	originalPageSize := hostListPageSize
	t.Cleanup(func() {
		fetchHostPageFn = originalFetchHostPage
		hostListPageSize = originalPageSize
	})
	hostListPageSize = 2

	pages := map[int]*hostListResponse{
		0: testHostPage(t, 6, "10.0.0.1", "10.0.0.2"),
		2: testHostPage(t, 6, "10.0.0.1", "10.0.0.2"),
		4: testHostPage(t, 6, "10.0.0.3"),
	}
	fetchHostPageFn = func(_ context.Context, _ *http.Client, _ string, _ string, offset, _ int, _ bool) (*hostListResponse, error) {
		page, ok := pages[offset]
		if !ok {
			t.Fatalf("unexpected page offset %d", offset)
		}
		return page, nil
	}

	hosts, err := fetchHostIps(context.Background(), "10.0.0.10")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(hosts, ","), "10.0.0.1,10.0.0.2,10.0.0.3"; got != want {
		t.Fatalf("hosts = %q, want %q", got, want)
	}
}

func TestParseInterfaceNamesSupportsPredictableNames(t *testing.T) {
	output := `1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP mode DEFAULT
3: ens160: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP mode DEFAULT
4: enp65s0f0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP mode DEFAULT
5: vlan100@eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT
6: bad;name: <BROADCAST> mtu 1500 state DOWN mode DEFAULT
`
	got := parseInterfaceNames(output)
	want := "eth0,ens160,enp65s0f0,vlan100"
	if joined := strings.Join(got, ","); joined != want {
		t.Fatalf("interfaces = %q, want %q", joined, want)
	}
	physical := parsePhysicalInterfaceNames("eth0\nenp65s0f0\nvnet0\ninvalid;name\n")
	filtered := filterPhysicalInterfaces(got, physical)
	if joined := strings.Join(filtered, ","); joined != "eth0,enp65s0f0" {
		t.Fatalf("physical interfaces = %q, want eth0,enp65s0f0", joined)
	}
	for _, name := range []string{"eth0", "ens160", "enp65s0f0", "bond0.42", "enp65s0f0:1"} {
		if !safeInterfaceName(name) {
			t.Fatalf("expected %q to be a safe interface name", name)
		}
	}
	for _, name := range []string{"", "eth0;id", "eth0/../../tmp", "eth 0"} {
		if safeInterfaceName(name) {
			t.Fatalf("expected %q to be rejected", name)
		}
	}
}

func TestDialSSHCancellationClosesHandshakeConnection(t *testing.T) {
	originalDial := dialTCPContext
	originalHandshake := newSSHClientConn
	t.Cleanup(func() {
		dialTCPContext = originalDial
		newSSHClientConn = originalHandshake
	})

	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() { serverConn.Close() })
	dialTCPContext = func(context.Context, string, string) (net.Conn, error) {
		return clientConn, nil
	}
	handshakeStopped := make(chan struct{})
	newSSHClientConn = func(conn net.Conn, _ string, _ *ssh.ClientConfig) (ssh.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
		_, err := conn.Read(make([]byte, 1))
		close(handshakeStopped)
		return nil, nil, nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, err := dialSSH(ctx, "127.0.0.1:22", &ssh.ClientConfig{})
		result <- err
	}()
	cancel()

	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("dialSSH() error = %v, want context cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("dialSSH did not return after cancellation")
	}
	select {
	case <-handshakeStopped:
	case <-time.After(time.Second):
		t.Fatal("SSH handshake did not stop after its connection was closed")
	}
}

func testHostPage(t *testing.T, totalMatches int, ips ...string) *hostListResponse {
	t.Helper()
	entities := make([]map[string]any, 0, len(ips))
	for _, ip := range ips {
		entities = append(entities, map[string]any{
			"status": map[string]any{
				"resources": map[string]any{
					"hypervisor": map[string]string{"ip": ip},
				},
			},
		})
	}
	payload := map[string]any{
		"metadata": map[string]int{"total_matches": totalMatches},
		"entities": entities,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	var page hostListResponse
	if err := json.Unmarshal(raw, &page); err != nil {
		t.Fatal(err)
	}
	return &page
}

func row(host, iface, slot, status, peer string) map[string]string {
	return map[string]string{
		"Host IP":          host,
		"Hostname":         "h",
		"Interface":        iface,
		"MAC Address":      "aa",
		"PCI Slot":         slot,
		"NIC Model":        "nic",
		"Interface Status": status,
		"Peer Switch":      peer,
		"Peer Port ID":     "UNKNOWN",
		"Port Description": "UNKNOWN",
	}
}
