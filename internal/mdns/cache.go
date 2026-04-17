package mdns

import (
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

type cache struct {
	mu sync.RWMutex

	// serviceTypes holds discovered types (PTR targets) from _services._dns-sd._udp.local.
	serviceTypes map[string]time.Time // type -> lastSeen

	// ptrInstances maps service type -> instance FQDNs.
	ptrInstances map[string]map[string]time.Time

	// srv maps instance FQDN -> SRV info.
	srv map[string]srvRecord

	// txt maps instance FQDN -> txt strings.
	txt map[string]txtRecord

	// addr maps hostname FQDN -> IPs.
	addr map[string]addrRecord

	// ttl stores best-effort ttl by name.
	ttl map[string]time.Duration
}

type srvRecord struct {
	Target   string
	Port     uint16
	LastSeen time.Time
}

type txtRecord struct {
	Values   []string
	LastSeen time.Time
}

type addrRecord struct {
	IPs      []net.IP
	LastSeen time.Time
}

func newCache() *cache {
	return &cache{
		serviceTypes: make(map[string]time.Time),
		ptrInstances: make(map[string]map[string]time.Time),
		srv:          make(map[string]srvRecord),
		txt:          make(map[string]txtRecord),
		addr:         make(map[string]addrRecord),
		ttl:          make(map[string]time.Duration),
	}
}

func (c *cache) noteTTL(name string, ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// Keep the max TTL we've seen (best-effort).
	if old, ok := c.ttl[name]; !ok || ttl > old {
		c.ttl[name] = ttl
	}
}

func (c *cache) addServiceType(serviceType string) {
	serviceType = strings.TrimSpace(serviceType)
	if serviceType == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.serviceTypes[serviceType] = time.Now()
}

func (c *cache) addInstancePTR(serviceType, instance string) {
	serviceType = strings.TrimSpace(serviceType)
	instance = strings.TrimSpace(instance)
	if serviceType == "" || instance == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	m, ok := c.ptrInstances[serviceType]
	if !ok {
		m = make(map[string]time.Time)
		c.ptrInstances[serviceType] = m
	}
	m[instance] = time.Now()
}

func (c *cache) setSRV(instance, target string, port uint16) {
	instance = strings.TrimSpace(instance)
	target = strings.TrimSpace(target)
	if instance == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.srv[instance] = srvRecord{Target: target, Port: port, LastSeen: time.Now()}
}

func (c *cache) setTXT(instance string, values []string) {
	instance = strings.TrimSpace(instance)
	if instance == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.txt[instance] = txtRecord{Values: append([]string(nil), values...), LastSeen: time.Now()}
}

func (c *cache) addAddr(host string, ip net.IP) {
	host = strings.TrimSpace(host)
	if host == "" || ip == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	rec := c.addr[host]
	rec.LastSeen = time.Now()
	// Dedup.
	for _, existing := range rec.IPs {
		if existing.Equal(ip) {
			c.addr[host] = rec
			return
		}
	}
	rec.IPs = append(rec.IPs, ip)
	c.addr[host] = rec
}

func (c *cache) snapshot(now time.Time) Snapshot {
	c.mu.RLock()
	defer c.mu.RUnlock()

	ptrTypes := make([]string, 0, len(c.serviceTypes))
	for t := range c.serviceTypes {
		ptrTypes = append(ptrTypes, t)
	}
	sort.Strings(ptrTypes)

	var services []ServiceEntry
	for serviceType, instMap := range c.ptrInstances {
		for instance := range instMap {
			srv, hasSRV := c.srv[instance]
			txt, hasTXT := c.txt[instance]
			ttl := c.ttl[instance]
			if ttl <= 0 {
				ttl = c.ttl[serviceType]
			}

			entry := ServiceEntry{
				ServiceType:      serviceType,
				InstanceName:     instance,
				InstanceHost:     "",
				Port:             0,
				TTL:              ttl,
				TXT:              map[string]string{},
				RawTXT:           nil,
				AdditionalFields: map[string]string{},
			}
			if hasSRV {
				entry.InstanceHost = srv.Target
				entry.Port = srv.Port
				hostTTL := c.ttl[srv.Target]
				if hostTTL > entry.TTL {
					entry.TTL = hostTTL
				}
			}
			if hasTXT {
				entry.RawTXT = append([]string(nil), txt.Values...)
				entry.TXT = parseTXT(txt.Values)
			}
			if entry.InstanceHost != "" {
				if addr, ok := c.addr[entry.InstanceHost]; ok {
					entry.IPs = append([]net.IP(nil), addr.IPs...)
					entry.IPv4, entry.IPv6 = pickIPs(entry.IPs)
				}
			}
			services = append(services, entry)
		}
	}

	// Stable-ish ordering: by port asc (0 last), then serviceType, then instance.
	sort.Slice(services, func(i, j int) bool {
		pi, pj := services[i].Port, services[j].Port
		if pi == 0 && pj != 0 {
			return false
		}
		if pi != 0 && pj == 0 {
			return true
		}
		if pi != pj {
			return pi < pj
		}
		if services[i].ServiceType != services[j].ServiceType {
			return services[i].ServiceType < services[j].ServiceType
		}
		return services[i].InstanceName < services[j].InstanceName
	})

	return Snapshot{
		CollectedAt: now,
		Services:    services,
		PTRTypes:    ptrTypes,
	}
}

func pickIPs(ips []net.IP) (ipv4 net.IP, ipv6 net.IP) {
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			if ipv4 == nil {
				ipv4 = ip4
			}
			continue
		}
		if ip.To16() != nil && ipv6 == nil {
			ipv6 = ip
		}
	}
	return ipv4, ipv6
}

func parseTXT(values []string) map[string]string {
	out := make(map[string]string, len(values))
	for _, v := range values {
		if v == "" {
			continue
		}
		k, val, ok := strings.Cut(v, "=")
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if ok {
			out[k] = val
		} else {
			out[k] = ""
		}
	}
	return out
}

