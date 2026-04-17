package mdns

import (
	"net"
	"time"
)

type ServiceEntry struct {
	ServiceType      string            // e.g. _http._tcp.local.
	InstanceName     string            // e.g. MyDevice._http._tcp.local.
	InstanceHost     string            // SRV target (hostname)
	Port             uint16            // SRV port
	TTL              time.Duration     // best-effort TTL
	IPv4             net.IP            // preferred IPv4 if known
	IPv6             net.IP            // preferred IPv6 if known
	IPs              []net.IP          // all known A/AAAA
	TXT              map[string]string // parsed TXT (k=v, or key->"")
	RawTXT           []string          // original TXT strings
	AdditionalFields map[string]string // optional derived fields (e.g. path from HTTP probe later)
}

type Snapshot struct {
	CollectedAt time.Time
	Services    []ServiceEntry
	PTRTypes    []string // service types discovered via _services._dns-sd._udp.local.
}

