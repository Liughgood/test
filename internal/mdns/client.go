package mdns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

const (
	mdnsPort = 5353
	mdnsIPv4 = "224.0.0.251"
	mdnsIPv6 = "ff02::fb"
)

type Options struct {
	InterfaceName string
	ListenWindow  time.Duration
	QueryInterval time.Duration
}

type Client struct {
	opts  Options
	cache *cache
}

func NewClient(opts Options) *Client {
	if opts.ListenWindow <= 0 {
		opts.ListenWindow = 10 * time.Second
	}
	if opts.QueryInterval <= 0 {
		opts.QueryInterval = 2 * time.Second
	}
	return &Client{opts: opts, cache: newCache()}
}

func (c *Client) Snapshot(ctx context.Context) (Snapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, c.opts.ListenWindow)
	defer cancel()

	ifaces, err := candidateIfaces(c.opts.InterfaceName)
	if err != nil {
		return Snapshot{}, err
	}
	if len(ifaces) == 0 {
		return Snapshot{}, errors.New("no usable multicast interfaces found")
	}

	pconn4, p4, err4 := listenIPv4MulticastShared(ifaces)
	pconn6, p6, err6 := listenIPv6MulticastShared(ifaces)
	if err4 != nil && err6 != nil {
		return Snapshot{}, fmt.Errorf("failed to listen (v4=%v, v6=%v)", err4, err6)
	}
	defer func() {
		if pconn4 != nil {
			_ = pconn4.Close()
		}
		if pconn6 != nil {
			_ = pconn6.Close()
		}
	}()

	// Readers.
	readErr := make(chan error, 2)
	if pconn4 != nil {
		go func() { readErr <- c.readLoop(ctx, pconn4) }()
	}
	if pconn6 != nil {
		go func() { readErr <- c.readLoop(ctx, pconn6) }()
	}

	// Query loop.
	ticker := time.NewTicker(c.opts.QueryInterval)
	defer ticker.Stop()

	// Initial query burst across interfaces.
	for _, iface := range ifaces {
		_ = c.sendServicesQuery(iface, pconn4, pconn6, p4, p6)
	}

	var firstErr error
	for {
		select {
		case <-ctx.Done():
			return c.cache.snapshot(time.Now()), firstErr
		case err := <-readErr:
			if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, net.ErrClosed) {
				continue
			}
			if firstErr == nil {
				firstErr = err
			}
		case <-ticker.C:
			types := c.getServiceTypes()
			for _, iface := range ifaces {
				_ = c.sendServicesQuery(iface, pconn4, pconn6, p4, p6)
				for _, t := range types {
					_ = c.sendQueryForType(iface, pconn4, pconn6, p4, p6, t)
					instances := c.getInstancesForType(t)
					for _, inst := range instances {
						_ = c.sendQueryForInstance(iface, pconn4, pconn6, p4, p6, inst)
						if host := c.getSRVTarget(inst); host != "" {
							_ = c.sendQueryForHost(iface, pconn4, pconn6, p4, p6, host)
						}
					}
				}
			}
		}
	}
}

// listenAndQueryOnIface removed: we listen once per family and join groups for all ifaces.

func (c *Client) readLoop(ctx context.Context, pconn *net.UDPConn) error {
	buf := make([]byte, 64*1024)
	for {
		_ = pconn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, _, err := pconn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				select {
				case <-ctx.Done():
					return ctx.Err()
				default:
					continue
				}
			}
			return err
		}
		msg := new(dns.Msg)
		if err := msg.Unpack(buf[:n]); err != nil {
			continue
		}
		c.ingestDNSMessage(msg)
	}
}

func (c *Client) ingestDNSMessage(msg *dns.Msg) {
	all := append([]dns.RR(nil), msg.Answer...)
	all = append(all, msg.Ns...)
	all = append(all, msg.Extra...)

	for _, rr := range all {
		hdr := rr.Header()
		if hdr == nil {
			continue
		}
		ttl := time.Duration(hdr.Ttl) * time.Second
		c.cache.noteTTL(hdr.Name, ttl)

		switch v := rr.(type) {
		case *dns.PTR:
			// _services._dns-sd._udp.local. PTR _http._tcp.local.
			ptrName := strings.ToLower(hdr.Name)
			if ptrName == "_services._dns-sd._udp.local." {
				c.cache.addServiceType(v.Ptr)
			} else {
				// ServiceType PTR InstanceName
				c.cache.addInstancePTR(hdr.Name, v.Ptr)
			}
		case *dns.SRV:
			c.cache.setSRV(hdr.Name, v.Target, v.Port)
		case *dns.TXT:
			c.cache.setTXT(hdr.Name, v.Txt)
		case *dns.A:
			c.cache.addAddr(hdr.Name, v.A)
		case *dns.AAAA:
			c.cache.addAddr(hdr.Name, v.AAAA)
		default:
			// ignore other record types for now
		}
	}
}

func (c *Client) getServiceTypes() []string {
	c.cache.mu.RLock()
	defer c.cache.mu.RUnlock()
	out := make([]string, 0, len(c.cache.serviceTypes))
	for t := range c.cache.serviceTypes {
		out = append(out, t)
	}
	return out
}

func (c *Client) getInstancesForType(serviceType string) []string {
	serviceType = ensureFQDN(serviceType)
	c.cache.mu.RLock()
	defer c.cache.mu.RUnlock()
	m := c.cache.ptrInstances[serviceType]
	out := make([]string, 0, len(m))
	for inst := range m {
		out = append(out, inst)
	}
	return out
}

func (c *Client) getSRVTarget(instance string) string {
	instance = ensureFQDN(instance)
	c.cache.mu.RLock()
	defer c.cache.mu.RUnlock()
	if srv, ok := c.cache.srv[instance]; ok {
		return srv.Target
	}
	return ""
}

func (c *Client) sendServicesQuery(iface *net.Interface, p4, p6 *net.UDPConn, pc4 ipv4Packet, pc6 ipv6Packet) error {
	return c.sendQuery(iface, p4, p6, pc4, pc6, "_services._dns-sd._udp.local.", dns.TypePTR)
}

func (c *Client) sendQueryForType(iface *net.Interface, p4, p6 *net.UDPConn, pc4 ipv4Packet, pc6 ipv6Packet, serviceType string) error {
	// For a type like _http._tcp.local., query PTR to discover instances.
	serviceType = ensureFQDN(serviceType)
	return c.sendQuery(iface, p4, p6, pc4, pc6, serviceType, dns.TypePTR)
}

func (c *Client) sendQueryForInstance(iface *net.Interface, p4, p6 *net.UDPConn, pc4 ipv4Packet, pc6 ipv6Packet, instance string) error {
	instance = ensureFQDN(instance)
	_ = c.sendQuery(iface, p4, p6, pc4, pc6, instance, dns.TypeSRV)
	return c.sendQuery(iface, p4, p6, pc4, pc6, instance, dns.TypeTXT)
}

func (c *Client) sendQueryForHost(iface *net.Interface, p4, p6 *net.UDPConn, pc4 ipv4Packet, pc6 ipv6Packet, host string) error {
	host = ensureFQDN(host)
	_ = c.sendQuery(iface, p4, p6, pc4, pc6, host, dns.TypeA)
	return c.sendQuery(iface, p4, p6, pc4, pc6, host, dns.TypeAAAA)
}

func (c *Client) sendQuery(iface *net.Interface, p4, p6 *net.UDPConn, pc4 ipv4Packet, pc6 ipv6Packet, name string, qtype uint16) error {
	m := new(dns.Msg)
	m.SetQuestion(ensureFQDN(name), qtype)
	// mDNS requires unicast-response bit sometimes; keep default, most devices respond anyway.
	m.RecursionDesired = false
	b, err := m.Pack()
	if err != nil {
		return err
	}
	var firstErr error
	if p4 != nil {
		if pc4 != nil {
			_ = pc4.SetMulticastInterface(iface)
		}
		if err := writeUDP(p4, &net.UDPAddr{IP: net.ParseIP(mdnsIPv4), Port: mdnsPort}, b); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if p6 != nil {
		if pc6 != nil {
			_ = pc6.SetMulticastInterface(iface)
		}
		if err := writeUDP(p6, &net.UDPAddr{IP: net.ParseIP(mdnsIPv6), Port: mdnsPort, Zone: iface.Name}, b); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func writeUDP(c *net.UDPConn, addr *net.UDPAddr, b []byte) error {
	_ = c.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
	_, err := c.WriteToUDP(b, addr)
	return err
}

func ensureFQDN(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "."
	}
	if !strings.HasSuffix(name, ".") {
		return name + "."
	}
	return name
}

func candidateIfaces(preferred string) ([]*net.Interface, error) {
	all, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []*net.Interface
	for i := range all {
		iface := &all[i]
		if preferred != "" && iface.Name != preferred {
			continue
		}
		// Need up + multicast.
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagMulticast == 0 {
			continue
		}
		// Skip loopback.
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		out = append(out, iface)
	}
	// If preferred specified and not found, return empty without error to surface better message upstream.
	return out, nil
}

func listenIPv4MulticastShared(ifaces []*net.Interface) (*net.UDPConn, ipv4Packet, error) {
	c, err := listenUDPReuse("udp4", "0.0.0.0:5353")
	if err != nil {
		return nil, nil, err
	}
	pc := ipv4PacketConn(c)
	if pc == nil {
		_ = c.Close()
		return nil, nil, errors.New("ipv4 packet conn not available")
	}
	for _, iface := range ifaces {
		_ = pc.JoinGroup(iface, &net.UDPAddr{IP: net.ParseIP(mdnsIPv4)})
	}
	_ = pc.SetMulticastLoopback(true)
	return c, pc, nil
}

func listenIPv6MulticastShared(ifaces []*net.Interface) (*net.UDPConn, ipv6Packet, error) {
	c, err := listenUDPReuse("udp6", "[::]:5353")
	if err != nil {
		return nil, nil, err
	}
	pc := ipv6PacketConn(c)
	if pc == nil {
		_ = c.Close()
		return nil, nil, errors.New("ipv6 packet conn not available")
	}
	for _, iface := range ifaces {
		_ = pc.JoinGroup(iface, &net.UDPAddr{IP: net.ParseIP(mdnsIPv6)})
	}
	_ = pc.SetMulticastLoopback(true)
	return c, pc, nil
}

func listenUDPReuse(network, addr string) (*net.UDPConn, error) {
	var lc net.ListenConfig
	lc.Control = func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			// Best-effort; ignore errors for portability.
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			// darwin supports SO_REUSEPORT (0x200 on some platforms); in Go's syscall it's defined on darwin.
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEPORT, 1)
		}); err != nil {
			serr = err
		}
		return serr
	}
	pc, err := lc.ListenPacket(context.Background(), network, addr)
	if err != nil {
		return nil, err
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, fmt.Errorf("expected UDPConn, got %T", pc)
	}
	// Avoid leaking fds on exec in some environments.
	_ = uc.SetWriteBuffer(64 * 1024)
	_ = uc.SetReadBuffer(256 * 1024)
	return uc, nil
}

type ipv4Packet interface {
	JoinGroup(*net.Interface, *net.UDPAddr) error
	SetMulticastInterface(*net.Interface) error
	SetMulticastLoopback(bool) error
}
type ipv6Packet interface {
	JoinGroup(*net.Interface, *net.UDPAddr) error
	SetMulticastInterface(*net.Interface) error
	SetMulticastLoopback(bool) error
}

