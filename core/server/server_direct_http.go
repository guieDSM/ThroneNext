package main

import (
	"ThroneCore/gen"
	"ThroneCore/internal/boxdns"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/sagernet/sing/common/control"
)

const (
	defaultDirectHttpTimeoutMs = 20000
	maxDirectHttpTimeoutMs     = 180000
	defaultDirectHttpMaxBytes  = 32 * 1024 * 1024
	hardDirectHttpMaxBytes     = 60 * 1024 * 1024
)

func isUsableDirectIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		// Reject sing-box FakeIP range (198.18.0.0/15); dialing it bypasses TUN and hangs.
		if ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
			return false
		}
		if ip4[0] == 0 {
			return false
		}
	}
	return true
}

func makePhysicalDialer(timeout time.Duration) *net.Dialer {
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}
	if boxdns.DnsManagerInstance != nil && boxdns.DnsManagerInstance.Monitor != nil {
		finder := control.NewDefaultInterfaceFinder()
		_ = finder.Update()
		dialer.Control = control.BindToInterfaceFunc(
			finder,
			func(network, address string) (string, int, error) {
				ifc := boxdns.DefaultInterface()
				if ifc == nil {
					return "", -1, errors.New("no physical default interface")
				}
				return ifc.Name, ifc.Index, nil
			},
		)
	}
	return dialer
}

func resolveDirectHostIPs(ctx context.Context, host string, physicalDialer *net.Dialer) ([]net.IP, error) {
	if parsed, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		ip := net.IP(parsed.AsSlice())
		return []net.IP{ip}, nil
	}

	var resolved []net.IP
	hasPhysicalMonitor := boxdns.DefaultInterface() != nil
	dnsServers := []string{"77.88.8.8:53", "8.8.8.8:53", "1.1.1.1:53"}

	if hasPhysicalMonitor {
		for _, dnsAddr := range dnsServers {
			r := &net.Resolver{
				PreferGo: true,
				Dial: func(rctx context.Context, network, _ string) (net.Conn, error) {
					dCtx, cancel := context.WithTimeout(rctx, 3*time.Second)
					defer cancel()
					return physicalDialer.DialContext(dCtx, "udp4", dnsAddr)
				},
			}
			lookupCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
			addrs, err := r.LookupIPAddr(lookupCtx, host)
			cancel()
			if err == nil {
				for _, a := range addrs {
					if isUsableDirectIP(a.IP) {
						resolved = append(resolved, a.IP)
					}
				}
				if len(resolved) > 0 {
					return resolved, nil
				}
			}
		}
	}

	// Fallback to OS resolver while still filtering FakeIP addresses.
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		if isUsableDirectIP(a.IP) {
			resolved = append(resolved, a.IP)
		}
	}
	if len(resolved) == 0 {
		return nil, fmt.Errorf("no routable non-FakeIP address resolved for %s", host)
	}
	return resolved, nil
}

func executeDirectHttpGet(ctx context.Context, req *gen.DirectHttpGetReq) *gen.DirectHttpGetResp {
	rawURL := strings.TrimSpace(req.GetUrl())
	parsedURL, err := url.Parse(rawURL)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		return &gen.DirectHttpGetResp{Error: To("Only HTTP and HTTPS URLs are supported.")}
	}

	timeoutMs := int(req.GetTimeoutMs())
	if timeoutMs <= 0 {
		timeoutMs = defaultDirectHttpTimeoutMs
	} else if timeoutMs > maxDirectHttpTimeoutMs {
		timeoutMs = maxDirectHttpTimeoutMs
	}
	timeout := time.Duration(timeoutMs) * time.Millisecond

	maxBytes := req.GetMaxBytes()
	if maxBytes <= 0 {
		maxBytes = defaultDirectHttpMaxBytes
	} else if maxBytes > hardDirectHttpMaxBytes {
		maxBytes = hardDirectHttpMaxBytes
	}

	dialTimeout := timeout
	if dialTimeout > 10*time.Second {
		dialTimeout = 10 * time.Second
	}
	physicalDialer := makePhysicalDialer(dialTimeout)
	plainDialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}

	transport := &http.Transport{
		ForceAttemptHTTP2:   true,
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: dialTimeout,
		DialContext: func(dctx context.Context, network, address string) (net.Conn, error) {
			host, port, splitErr := net.SplitHostPort(address)
			if splitErr != nil {
				return physicalDialer.DialContext(dctx, network, address)
			}
			ips, resolveErr := resolveDirectHostIPs(dctx, host, physicalDialer)
			if resolveErr != nil {
				return nil, resolveErr
			}
			var lastErr error
			attemptTimeout := dialTimeout
			if len(ips) > 1 && attemptTimeout > 5*time.Second {
				attemptTimeout = 5 * time.Second
			}
			for _, ip := range ips {
				dialNet := network
				if ip.To4() != nil {
					if dialNet == "tcp" {
						dialNet = "tcp4"
					} else if dialNet == "udp" {
						dialNet = "udp4"
					}
				} else if dialNet == "tcp" {
					dialNet = "tcp6"
				} else if dialNet == "udp" {
					dialNet = "udp6"
				}
				target := net.JoinHostPort(ip.String(), port)
				attemptCtx, attemptCancel := context.WithTimeout(dctx, attemptTimeout)
				var conn net.Conn
				if ip.IsLoopback() || boxdns.DefaultInterface() == nil {
					conn, lastErr = plainDialer.DialContext(attemptCtx, dialNet, target)
				} else {
					conn, lastErr = physicalDialer.DialContext(attemptCtx, dialNet, target)
				}
				attemptCancel()
				if lastErr == nil {
					return conn, nil
				}
			}
			if lastErr == nil {
				lastErr = fmt.Errorf("failed to dial %s", address)
			}
			return nil, lastErr
		},
	}
	if req.GetAllowInsecureTls() {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(nextReq *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			if len(via) > 0 && via[0].URL.Scheme == "https" && nextReq.URL.Scheme != "https" {
				return errors.New("redirect from HTTPS to insecure HTTP blocked")
			}
			if len(via) > 0 {
				for name, values := range via[0].Header {
					if _, exists := nextReq.Header[name]; !exists {
						nextReq.Header[name] = append([]string(nil), values...)
					}
				}
			}
			return nil
		},
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return &gen.DirectHttpGetResp{Error: To(err.Error())}
	}
	for _, hdr := range req.GetHeaders() {
		name := strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "").Replace(hdr.GetName()))
		val := strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "").Replace(hdr.GetValue()))
		if name == "" {
			continue
		}
		if strings.EqualFold(name, "User-Agent") {
			httpReq.Header.Set("User-Agent", val)
		} else {
			httpReq.Header.Add(name, val)
		}
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		return &gen.DirectHttpGetResp{Error: To(err.Error())}
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, maxBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return &gen.DirectHttpGetResp{Error: To(err.Error())}
	}
	if int64(len(body)) > maxBytes {
		return &gen.DirectHttpGetResp{Error: To(fmt.Sprintf("response exceeds limit (%d bytes)", maxBytes))}
	}

	outHeaders := make([]*gen.HttpHeader, 0, len(resp.Header))
	for k, vals := range resp.Header {
		for _, v := range vals {
			outHeaders = append(outHeaders, &gen.HttpHeader{
				Name:  To(k),
				Value: To(v),
			})
		}
	}

	out := &gen.DirectHttpGetResp{
		StatusCode: To(int32(resp.StatusCode)),
		Body:       body,
		Headers:    outHeaders,
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		out.Error = To(fmt.Sprintf("HTTP %d %s", resp.StatusCode, resp.Status))
	}
	return out
}

// DirectHttpGet performs an HTTP(S) GET over the physical default interface,
// bypassing TUN and local proxies while a VPN tunnel is running.
func (s *server) DirectHttpGet(ctx context.Context, in *gen.DirectHttpGetReq) (*gen.DirectHttpGetResp, error) {
	return executeDirectHttpGet(ctx, in), nil
}
