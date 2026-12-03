# Nutanix LLDP Report Tool

A GoLang utility to collect LLDP and NIC status information from Nutanix hosts, exporting results to CSV. Supports querying Nutanix Prism Central APIs and direct host IP input for flexible deployment.

## Author

Prajwal Vernekar (prajwal.vernekar@nutanix.com)

## Disclaimer

Use this tool at your own risk. Ensure proper permissions and testing in non-production environments first.

---

## Features

- Collects LLDP data from network interfaces on Nutanix hosts.
- Gathers NIC details, including MAC Address, NIC Model, PCI Slot, and Interface Status.
- Supports querying Nutanix Prism Central APIs to discover hosts.
- Runs commands over SSH for direct IP-based collection.
- Export results to a CSV file for analysis.
- Configurable via flags, environment variables, or an external config file.
- Supports multi-threading for faster execution.
- Debug logs and output directory for troubleshooting.

---

## Requirements

- Go 1.25.4+ (to build)
- SSH access to Linux hosts. Remote collection uses `ip`, `ethtool`, `lspci`,
  `dmidecode`, and `lldpctl`.
- Nutanix Prism Central API credentials when using `--pcs`.

Windows binaries are supported as launchers, including Windows path expansion
for `~`. They still collect data from Linux hosts; Windows is not a supported
remote host operating system.

## Usage

### Basic usage

```sh
# Discover hosts through Prism Central.
getTor --pcs

# Read direct host addresses from host_ips.txt.
getTor
```


### Flags

| Flag | Description |
|---|---|
| `--pcs` | Discover hosts through Prism Central. |
| `--apipass` | API password; prefer `GETTOR_API_PASS` or `api_pass` in a mode-0600 config file. |
| `--sshpass` | SSH password; prefer `GETTOR_SSH_PASS` or key authentication. |
| `--sshkey` | SSH private-key path. Use `ssh_key_passphrase` for an encrypted key. |
| `--known-hosts` | `known_hosts` file used to verify known SSH host keys. |
| `--api-ca` | PEM CA bundle used to validate Prism Central TLS. |
| `--insecure-tls` | Skip Prism Central TLS validation. Use only for a trusted self-signed endpoint. |
| `--config` | Configuration file path; its extension is optional. |
| `--create-config` | Create a secure sample configuration and exit. |
| `--debug` | Save remote-command output in `debug_dir` with owner-only permissions. |
| `--version` | Show version and build metadata. |

```sh
getTor --pcs --sshkey ~/.ssh/id_rsa --known-hosts ~/.ssh/known_hosts
```

Passwords supplied as flags can be visible in the process list. Prefer
environment variables or a configuration file with mode `0600`.

### SSH host-key behavior

When `ssh_known_hosts` or `--known-hosts` is configured, a host with a known
matching key is verified. An unknown host is accepted for this scan and logs
its SHA-256 fingerprint, so inventory collection is not halted. A changed or
revoked key is rejected and only that host is skipped. The tool does not add
keys to `known_hosts`; review the logged fingerprint and add a trusted key
outside the tool to make subsequent scans fully verified.


### Configuration File (`config.yaml`)

You can customize the operation via a YAML file:  

```
api_user: admin
# api_pass: yourapipass_here       # Or GETTOR_API_PASS
ssh_user: root
# ssh_pass: your_ssh_password_here # Prefer ssh_key_file or GETTOR_SSH_PASS
# ssh_key_file: /path/to/private_key
# ssh_key_passphrase: passphrase   # For an encrypted private key
# ssh_known_hosts: ~/.ssh/known_hosts
# api_ca_file: /path/to/prism-ca.pem
# insecure_skip_tls_verify: false  # true only for trusted self-signed Prism TLS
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
```

---

## Sample Output

```
Host IP,Hostname,Interface,MAC Address,PCI Slot,NIC Model,Interface Status,Peer Switch,Peer Port ID,Port Description,Redundancy
10.48.X2.XX,Galactus-4,eth0,40:a6:b7:94:XX:XX,Slot 1,Intel Corporation Ethernet Controller XXV710 for 25GbE SFP28,up,p4r6r09-leaf1,ethernet22:4,Big Cloud Fabric Switch Port ethernet22:4,REDUNDANT
10.48.X2.XX,Galactus-4,eth1,40:a6:b7:94:XX:XX,Slot 1,Intel Corporation Ethernet Controller XXV710 for 25GbE SFP28,up,p4r6r09-leaf2,ethernet22:4,Big Cloud Fabric Switch Port ethernet22:4,REDUNDANT
10.48.X2.XX,Galactus-5,eth0,00:e0:ed:e9:XX:XX,Slot 1,Intel Corporation Ethernet Controller XXV710 for 25GbE SFP28,up,p4r6r09-leaf1,ethernet23:2,Big Cloud Fabric Switch Port ethernet23:2,REDUNDANT
10.48.X2.XX,Galactus-5,eth1,00:e0:ed:e9:XX:XX,Slot 1,Intel Corporation Ethernet Controller XXV710 for 25GbE SFP28,up,p4r6r09-leaf2,ethernet23:2,Big Cloud Fabric Switch Port ethernet23:2,REDUNDANT
10.48.X2.XX,Galactus-2,eth0,40:a6:b7:94:XX:XX,Slot 1,Intel Corporation Ethernet Controller XXV710 for 25GbE SFP28,up,p4r6r09-leaf1,ethernet22:2,Big Cloud Fabric Switch Port ethernet22:2,REDUNDANT
10.48.X2.XX,Galactus-2,eth1,40:a6:b7:94:XX:XX,Slot 1,Intel Corporation Ethernet Controller XXV710 for 25GbE SFP28,up,p4r6r09-leaf2,ethernet22:2,Big Cloud Fabric Switch Port ethernet22:2,REDUNDANT
10.48.X2.XX,Galactus-3,eth0,40:a6:b7:94:XX:XX,Slot 1,Intel Corporation Ethernet Controller XXV710 for 25GbE SFP28,up,p4r6r09-leaf1,ethernet22:3,Big Cloud Fabric Switch Port ethernet22:3,REDUNDANT
10.48.X2.XX,Galactus-3,eth1,40:a6:b7:94:XX:XX,Slot 1,Intel Corporation Ethernet Controller XXV710 for 25GbE SFP28,up,p4r6r09-leaf2,ethernet22:3,Big Cloud Fabric Switch Port ethernet22:3,REDUNDANT
10.48.X2.XX,Galactus-1,eth0,40:a6:b7:94:XX:XX,Slot 1,Intel Corporation Ethernet Controller XXV710 for 25GbE SFP28,up,p4r6r09-leaf1,ethernet22:1,Big Cloud Fabric Switch Port ethernet22:1,REDUNDANT
10.48.X2.XX,Galactus-1,eth1,40:a6:b7:94:XX:XX,Slot 1,Intel Corporation Ethernet Controller XXV710 for 25GbE SFP28,up,p4r6r09-leaf2,ethernet22:1,Big Cloud Fabric Switch Port ethernet22:1,REDUNDANT
```

---

## Building Binaries

You can build the executable binaries for your target platform using Go. For example:

Linux AMD64
```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w -X main.version=Cust_Version -X main.buildDate=$(date +%Y-%m-%d)" -o dist/getTor-linux-amd64 .
```

macOS AMD64
```sh
CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="-s -w -X main.version=Cust_Version -X main.buildDate=$(date +%Y-%m-%d)" -o dist/getTor-darwin-amd64 .
```

macOS ARM64
```sh
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w -X main.version=Cust_Version -X main.buildDate=$(date +%Y-%m-%d)" -o dist/getTor-darwin-arm64 .
```

Windows AMD64
```sh
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w -X main.version=Cust_Version -X main.buildDate=$(date +%Y-%m-%d)" -o dist/getTor-windows-amd64.exe .
```

  
> Place your built binaries in a `dist/` folder or similar for easier management.

---

## Releases

Pre-built binaries for supported platforms are available in the [Releases](https://github.com/lTSPV75BRO/nutanix-lldp-report/releases) section of this repository, making it easy to download and use without building from source.

---

## License

MIT License. See [LICENSE](LICENSE) for details.

---

## Contributing

Contributions are welcome! Please fork the repository, create a branch, and submit a pull request.

---
*Happy network auditing with the Nutanix LLDP tool!*
