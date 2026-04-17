package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"mdnsmap/internal/mdns"
)

type Options struct {
	Timeout time.Duration
	Workers int
}

type Prober struct {
	opts Options
}

func NewProber(opts Options) *Prober {
	if opts.Timeout <= 0 {
		opts.Timeout = 3 * time.Second
	}
	if opts.Workers <= 0 {
		opts.Workers = 200
	}
	return &Prober{opts: opts}
}

func (p *Prober) EnrichServices(ctx context.Context, services []mdns.ServiceEntry) []mdns.ServiceEntry {
	type job struct {
		i int
	}

	out := make([]mdns.ServiceEntry, len(services))
	copy(out, services)

	jobs := make(chan job)
	var wg sync.WaitGroup

	workers := p.opts.Workers
	if workers > len(out) {
		workers = len(out)
	}

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				s := out[j.i]
				if s.AdditionalFields == nil {
					s.AdditionalFields = map[string]string{}
				}
				p.enrichOne(ctx, &s)
				out[j.i] = s
			}
		}()
	}

	for i := range out {
		select {
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return out
		case jobs <- job{i: i}:
		}
	}
	close(jobs)
	wg.Wait()
	return out
}

func (p *Prober) enrichOne(ctx context.Context, s *mdns.ServiceEntry) {
	if s.IPv4 == nil || s.Port == 0 {
		return
	}

	// Lightweight TCP connect first.
	addr := fmt.Sprintf("%s:%d", s.IPv4.String(), s.Port)
	d := net.Dialer{Timeout: p.opts.Timeout}
	c, err := d.DialContext(ctx, "tcp4", addr)
	if err != nil {
		return
	}
	_ = c.Close()
	s.AdditionalFields["tcp"] = "open"

	// If it smells like HTTP, try HTTP/HTTPS.
	if isHTTPish(*s) {
		if accessType, ok := s.TXT["accessType"]; ok && strings.EqualFold(accessType, "https") {
			p.tryHTTPS(ctx, s)
			return
		}
		// Try HTTP first, then HTTPS.
		if p.tryHTTP(ctx, s) {
			return
		}
		p.tryHTTPS(ctx, s)
	}
}

func isHTTPish(s mdns.ServiceEntry) bool {
	st := strings.ToLower(s.ServiceType)
	if strings.Contains(st, "_http.") || strings.Contains(st, "_https.") {
		return true
	}
	if s.Port == 80 || s.Port == 443 || s.Port == 5000 || s.Port == 8080 || s.Port == 8000 {
		return true
	}
	return false
}

func (p *Prober) tryHTTP(ctx context.Context, s *mdns.ServiceEntry) bool {
	u := fmt.Sprintf("http://%s:%d/", s.IPv4.String(), s.Port)
	req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
	client := &http.Client{
		Timeout: p.opts.Timeout,
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: p.opts.Timeout}).DialContext,
			TLSHandshakeTimeout:   p.opts.Timeout,
			ResponseHeaderTimeout: p.opts.Timeout,
			ExpectContinueTimeout: p.opts.Timeout,
			DisableKeepAlives:     true,
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	p.fillHTTPFields(s, resp)
	s.AdditionalFields["path"] = "/"
	s.AdditionalFields["scheme"] = "http"
	return true
}

func (p *Prober) tryHTTPS(ctx context.Context, s *mdns.ServiceEntry) bool {
	u := fmt.Sprintf("https://%s:%d/", s.IPv4.String(), s.Port)
	req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
	client := &http.Client{
		Timeout: p.opts.Timeout,
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: p.opts.Timeout}).DialContext,
			TLSClientConfig:       &tls.Config{InsecureSkipVerify: true}, // best-effort banner only
			TLSHandshakeTimeout:   p.opts.Timeout,
			ResponseHeaderTimeout: p.opts.Timeout,
			ExpectContinueTimeout: p.opts.Timeout,
			DisableKeepAlives:     true,
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	p.fillHTTPFields(s, resp)
	s.AdditionalFields["path"] = "/"
	s.AdditionalFields["scheme"] = "https"
	return true
}

func (p *Prober) fillHTTPFields(s *mdns.ServiceEntry, resp *http.Response) {
	s.AdditionalFields["httpStatus"] = fmt.Sprintf("%d", resp.StatusCode)
	if v := resp.Header.Get("Server"); v != "" {
		s.AdditionalFields["httpServer"] = v
	}
	if v := resp.Header.Get("WWW-Authenticate"); v != "" {
		s.AdditionalFields["httpAuth"] = v
	}
	// Best-effort HTML title.
	title := sniffTitle(resp.Body, 64*1024)
	if title != "" {
		s.AdditionalFields["httpTitle"] = title
	}
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>\s*(.*?)\s*</title>`)

func sniffTitle(r io.Reader, max int64) string {
	br := bufio.NewReader(io.LimitReader(r, max))
	b, _ := io.ReadAll(br)
	m := titleRe.FindSubmatch(b)
	if len(m) < 2 {
		return ""
	}
	t := strings.TrimSpace(string(m[1]))
	t = strings.Join(strings.Fields(t), " ")
	return t
}

