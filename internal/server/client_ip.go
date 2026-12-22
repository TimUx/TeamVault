package server

import (
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
)

var warnUntrustedProxy sync.Once

// clientIP is the address used for login limits and the audit log. Behind a
// trusted proxy it is the last X-Forwarded-For entry: the one our own proxy
// appended. Everything before it comes from the client and can be made up.
func (a *API) clientIP(r *http.Request) string {
	peer := r.RemoteAddr
	if host, _, err := net.SplitHostPort(peer); err == nil {
		peer = host
	}
	values := r.Header.Values("X-Forwarded-For")
	if len(values) == 0 {
		return peer
	}
	if !a.trustForwarded(r) {
		warnUntrustedProxy.Do(func() {
			log.Println("WARN: X-Forwarded-For received, but proxy headers are not trusted. Behind a reverse proxy all users share one login limit; see admin guide 6.1")
		})
		return peer
	}
	list := strings.Split(values[len(values)-1], ",")
	last := strings.TrimSpace(list[len(list)-1])
	if ip, err := netip.ParseAddr(last); err == nil {
		return ip.Unmap().String()
	}
	if ap, err := netip.ParseAddrPort(last); err == nil {
		return ap.Addr().Unmap().String()
	}
	return peer
}
