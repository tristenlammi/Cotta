package tlsx

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// RequireHTTPS lets HTTPS requests through and sends plain HTTP ones to
// https:// on the same host, port and path. Two kinds of plain HTTP are let
// through as well: requests addressed to this machine itself, which never
// touch the network, and requests an HTTPS proxy passed on.
func RequireHTTPS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil || isLoopback(r.Host) || ForwardedHTTPS(r) {
			next.ServeHTTP(w, r)
			return
		}
		h := w.Header()
		h.Set("Cache-Control", "no-store") // so COTTA_HTTPS=off works later
		h.Set("Connection", "close")
		h.Set("X-Content-Type-Options", "nosniff")
		if r.Header.Get("X-Forwarded-Proto") == "" && (r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Real-Ip") != "") {
			// A proxy that doesn't say how the visitor connected. If it was
			// over HTTPS, a redirect would go round in circles.
			http.Error(w, "The proxy in front of Cotta doesn't say whether you connected over HTTPS.\n"+
				"Make it send the header \"X-Forwarded-Proto: https\", or set COTTA_HTTPS=off in Cotta's .env file and run ./update.sh.", http.StatusBadRequest)
			return
		}
		if r.Host == "" {
			http.Error(w, "This port answers https:// only.", http.StatusBadRequest)
			return
		}
		host := r.Host
		if !hasPort(host) && r.Header.Get("X-Forwarded-Proto") == "" {
			host += ":80" // what http:// without a port means; https:// would mean 443
		}
		path := r.URL.RequestURI()
		if !strings.HasPrefix(path, "/") {
			path = "/"
		}
		// 307 rather than 301 or 308: browsers don't remember it.
		h.Set("Location", "https://"+host+path)
		w.WriteHeader(http.StatusTemporaryRedirect)
	})
}

func hasPort(host string) bool {
	_, port, err := net.SplitHostPort(host)
	return err == nil && port != ""
}

func isLoopback(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

// ForwardedHTTPS reports whether a proxy says the visitor used HTTPS. With
// several proxies the first entry is the visitor's; Traefik writes "wss" for
// WebSockets.
func ForwardedHTTPS(r *http.Request) bool {
	p, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ",")
	p = strings.ToLower(strings.TrimSpace(p))
	return p == "https" || p == "wss"
}
