package render

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"mdnsmap/internal/mdns"
)

type TextOptions struct {
	Snapshot      mdns.Snapshot
	Services      []mdns.ServiceEntry
	FilteredCIDR  string
	FilteredPorts string
}

func Text(opts TextOptions) string {
	var b strings.Builder

	_ = opts.FilteredCIDR
	_ = opts.FilteredPorts

	b.WriteString("services:\n")
	for _, s := range opts.Services {
		label := serviceLabel(s.ServiceType)
		fmt.Fprintf(&b, "%d/tcp %s:\n", s.Port, label)

		name := instanceDisplayName(s.InstanceName, s.ServiceType)
		if name != "" {
			fmt.Fprintf(&b, "Name=%s\n", name)
		}
		if s.IPv4 != nil {
			fmt.Fprintf(&b, "IPv4=%s\n", s.IPv4.String())
		}
		if s.IPv6 != nil {
			fmt.Fprintf(&b, "IPv6=%s\n", s.IPv6.String())
		}
		if s.InstanceHost != "" {
			fmt.Fprintf(&b, "Hostname=%s\n", trimDot(s.InstanceHost))
		}
		if s.TTL > 0 {
			fmt.Fprintf(&b, "TTL=%d\n", int64(s.TTL.Round(time.Second).Seconds()))
		}

		if v, ok := s.AdditionalFields["path"]; ok && v != "" {
			fmt.Fprintf(&b, "path=%s\n", v)
		}

		// Render TXT k=v in one line (qdiscover-like), stable ordering.
		if len(s.TXT) > 0 {
			keys := make([]string, 0, len(s.TXT))
			for k := range s.TXT {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			parts := make([]string, 0, len(keys))
			for _, k := range keys {
				v := s.TXT[k]
				if v == "" {
					parts = append(parts, k)
				} else {
					parts = append(parts, fmt.Sprintf("%s=%s", k, v))
				}
			}
			b.WriteString(strings.Join(parts, ","))
			b.WriteString("\n")
		}

		// Render select probe fields in a compact way.
		probeParts := probeSummaryParts(s.AdditionalFields)
		if len(probeParts) > 0 {
			b.WriteString(strings.Join(probeParts, ","))
			b.WriteString("\n")
		}
	}

	b.WriteString("answers:\n")
	b.WriteString("PTR:\n")
	for _, t := range opts.Snapshot.PTRTypes {
		b.WriteString(trimDot(t))
		b.WriteString("\n")
	}

	return b.String()
}

func serviceLabel(serviceType string) string {
	s := strings.TrimSpace(serviceType)
	s = strings.TrimSuffix(s, ".")
	s = strings.TrimSuffix(s, "local")
	s = strings.TrimSuffix(s, ".")
	// Expect _name._tcp.local or _name._udp.local
	parts := strings.Split(s, ".")
	for _, p := range parts {
		if strings.HasPrefix(p, "_") && p != "_tcp" && p != "_udp" {
			return strings.TrimPrefix(p, "_")
		}
	}
	// fallback
	return trimDot(serviceType)
}

func instanceDisplayName(instance, serviceType string) string {
	instance = trimDot(strings.TrimSpace(instance))
	serviceType = trimDot(strings.TrimSpace(serviceType))
	if instance == "" {
		return ""
	}
	if serviceType != "" && strings.HasSuffix(instance, serviceType) {
		instance = strings.TrimSuffix(instance, serviceType)
		instance = strings.TrimSuffix(instance, ".")
	}
	return instance
}

func trimDot(s string) string {
	return strings.TrimSuffix(s, ".")
}

func probeSummaryParts(fields map[string]string) []string {
	if len(fields) == 0 {
		return nil
	}
	var out []string
	// Keep stable order; only include a few high-signal keys.
	for _, k := range []string{"scheme", "httpStatus", "httpServer", "httpAuth", "httpTitle"} {
		if v, ok := fields[k]; ok && v != "" {
			out = append(out, fmt.Sprintf("%s=%s", k, v))
		}
	}
	return out
}

