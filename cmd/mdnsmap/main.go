package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"mdnsmap/internal/mdns"
	"mdnsmap/internal/ports"
	"mdnsmap/internal/probe"
	"mdnsmap/internal/render"
)

func main() {
	var (
		demo      = flag.Bool("demo", false, "print demo output and exit")
		cidrStr   = flag.String("cidr", "", "IPv4 CIDR filter (e.g. 192.168.1.0/24)")
		portsStr  = flag.String("ports", "", "ports/ranges (e.g. 1-1024,445,5000)")
		ifaceName = flag.String("iface", "", "interface name (optional)")
		listenFor = flag.Duration("listen", 10*time.Second, "mDNS listen window")
		qEvery    = flag.Duration("qevery", 2*time.Second, "mDNS query interval")
		timeout   = flag.Duration("timeout", 3*time.Second, "per-probe timeout")
		workers   = flag.Int("workers", 200, "max concurrent probes")
	)
	flag.Parse()

	if *demo {
		fmt.Print(demoOutput())
		return
	}

	if *cidrStr == "" || *portsStr == "" {
		fmt.Fprintln(os.Stderr, "missing required flags: --cidr and --ports")
		flag.Usage()
		os.Exit(2)
	}

	cidr, err := ports.ParseCIDR(*cidrStr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid --cidr:", err)
		os.Exit(2)
	}
	portSet, err := ports.ParsePortSet(*portsStr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid --ports:", err)
		os.Exit(2)
	}

	ctx := context.Background()
	mc := mdns.NewClient(mdns.Options{
		InterfaceName: *ifaceName,
		ListenWindow:  *listenFor,
		QueryInterval: *qEvery,
	})
	snap, mdnsErr := mc.Snapshot(ctx)

	services := ports.FilterSnapshotServices(snap.Services, cidr, portSet)

	p := probe.NewProber(probe.Options{
		Timeout: *timeout,
		Workers: *workers,
	})
	services = p.EnrichServices(ctx, services)

	out := render.Text(render.TextOptions{
		Snapshot:      snap,
		Services:      services,
		FilteredCIDR:  *cidrStr,
		FilteredPorts: *portsStr,
	})
	fmt.Print(out)

	if mdnsErr != nil {
		// Non-fatal: still output what we collected.
		fmt.Fprintln(os.Stderr, "warning: mdns collection error:", mdnsErr)
	}
}

func demoOutput() string {
	snap := mdns.Snapshot{
		CollectedAt: time.Now(),
		PTRTypes: []string{
			"_workstation._tcp.local.",
			"_http._tcp.local.",
			"_smb._tcp.local.",
			"_qdiscover._tcp.local.",
			"_device-info._tcp.local.",
			"_afpovertcp._tcp.local.",
		},
	}
	services := []mdns.ServiceEntry{
		{
			ServiceType:  "_qdiscover._tcp.local.",
			InstanceName: "slw-nas._qdiscover._tcp.local.",
			InstanceHost: "slw-nas.local.",
			Port:         5000,
			TTL:          10 * time.Second,
			IPv4:         net.ParseIP("192.168.1.10").To4(),
			IPv6:         net.ParseIP("fe80::265e:beff:fe69:a313"),
			TXT: map[string]string{
				"accessType":    "https",
				"accessPort":    "86",
				"model":         "TS-X64",
				"displayModel":  "TS-464C",
				"fwVer":         "5.2.9",
				"fwBuildNum":    "20260214",
				"someFlagOnlyK": "",
			},
			AdditionalFields: map[string]string{"path": "/"},
		},
	}
	return render.Text(render.TextOptions{Snapshot: snap, Services: services})
}

