package ports

import (
	"net"

	"mdnsmap/internal/mdns"
)

func FilterSnapshotServices(in []mdns.ServiceEntry, cidr *net.IPNet, portSet PortSet) []mdns.ServiceEntry {
	out := make([]mdns.ServiceEntry, 0, len(in))
	for _, s := range in {
		// Must have SRV port resolved.
		if s.Port == 0 {
			continue
		}
		if !portSet.Has(s.Port) {
			continue
		}

		ipv4 := s.IPv4
		if ipv4 == nil {
			// Prefer any IPv4 in IPs.
			for _, ip := range s.IPs {
				if ip4 := ip.To4(); ip4 != nil {
					ipv4 = ip4
					break
				}
			}
		}
		if ipv4 == nil || !cidr.Contains(ipv4) {
			continue
		}
		s.IPv4 = ipv4
		out = append(out, s)
	}
	return out
}

