package ports

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

type PortSet map[uint16]struct{}

func (ps PortSet) Has(p uint16) bool {
	_, ok := ps[p]
	return ok
}

func (ps PortSet) Sorted() []uint16 {
	out := make([]uint16, 0, len(ps))
	for p := range ps {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func ParseCIDR(s string) (*net.IPNet, error) {
	_, n, err := net.ParseCIDR(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	// Only IPv4 for now (per plan semantics).
	if n.IP.To4() == nil {
		return nil, fmt.Errorf("only IPv4 CIDR supported (got %q)", s)
	}
	return n, nil
}

func ParsePortSet(s string) (PortSet, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("empty ports")
	}
	out := make(PortSet)
	parts := strings.Split(s, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			a, err := parsePort(lo)
			if err != nil {
				return nil, fmt.Errorf("invalid port %q: %w", lo, err)
			}
			b, err := parsePort(hi)
			if err != nil {
				return nil, fmt.Errorf("invalid port %q: %w", hi, err)
			}
			if a > b {
				a, b = b, a
			}
			for p := a; p <= b; p++ {
				out[p] = struct{}{}
				if p == 65535 {
					break
				}
			}
			continue
		}
		p, err := parsePort(part)
		if err != nil {
			return nil, fmt.Errorf("invalid port %q: %w", part, err)
		}
		out[p] = struct{}{}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no ports parsed from %q", s)
	}
	return out, nil
}

func parsePort(s string) (uint16, error) {
	s = strings.TrimSpace(s)
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, err
	}
	if n < 1 || n > 65535 {
		return 0, fmt.Errorf("out of range: %d", n)
	}
	return uint16(n), nil
}

