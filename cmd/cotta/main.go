// Cotta — self-hosted SSH in the browser.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"cotta/internal/api"
	"cotta/internal/auth"
	"cotta/internal/session"
	"cotta/internal/store"
	"cotta/internal/tlsx"
	"cotta/internal/vault"
	"cotta/web"
)

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// healthcheck is what the container's HEALTHCHECK runs: the image has no
// shell or curl, so the binary probes itself. Plain HTTP to this machine
// itself is always answered.
func healthcheck(addr string) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		os.Exit(1)
	}
	c := http.Client{Timeout: 3 * time.Second}
	res, err := c.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil || res.StatusCode != http.StatusOK {
		os.Exit(1)
	}
	os.Exit(0)
}

// printFingerprint is how update.sh learns the fingerprint of Cotta's
// certificate authority. It fails when that authority isn't in use.
func printFingerprint(dataDir string) {
	on, err := httpsOn(os.Getenv("COTTA_HTTPS"))
	if err != nil || !on || os.Getenv("COTTA_TLS_CERT") != "" {
		os.Exit(1)
	}
	fp, err := tlsx.SavedFingerprint(dataDir)
	if err != nil {
		os.Exit(1)
	}
	fmt.Println(fp)
	os.Exit(0)
}

// setupCodeOutput returns the active setup code while setup is still to be
// done, without creating or modifying any files.
func setupCodeOutput(dataDir string) (string, bool) {
	code, err := auth.ReadSetupCode(dataDir)
	if err != nil {
		return "", false
	}
	init, err := store.VaultInitialized(filepath.Join(dataDir, "cotta.db"))
	if err != nil || init {
		return "", false
	}
	return code, true
}

// printSetupCode is how update.sh (and the user) reads the one-time setup code
// before the vault has been initialised.
func printSetupCode(dataDir string) {
	code, ok := setupCodeOutput(dataDir)
	if !ok {
		os.Exit(1)
	}
	fmt.Println(code)
	os.Exit(0)
}

func prepareSetupCode(dataDir string, v *vault.Vault, logf func(string, ...any)) (*auth.SetupCode, error) {
	init, err := v.Initialized()
	if err != nil {
		return nil, fmt.Errorf("checking vault: %w", err)
	}
	if init {
		if err := auth.RemoveSetupCode(dataDir); err != nil && logf != nil {
			logf("warning: couldn't remove leftover setup code file: %v", err)
		}
		return nil, nil
	}
	return auth.EnsureSetupCode(dataDir, logf)
}

// firstPort is where the search for a free port starts. Inside the Docker
// image the addresses are fixed and the published port is chosen by
// update.sh instead.
const firstPort = 8230

// listen opens addr. With no address configured it takes the first unused
// port counting up from firstPort.
func listen(addr string) (net.Listener, error) {
	if addr != "" {
		return net.Listen("tcp", addr)
	}
	var err error
	for port := firstPort; port < firstPort+100; port++ {
		var ln net.Listener
		if ln, err = net.Listen("tcp", fmt.Sprintf(":%d", port)); err == nil {
			if port != firstPort {
				log.Printf("port %d is in use; using %d instead", firstPort, port)
			}
			return ln, nil
		}
	}
	return nil, fmt.Errorf("no free port between %d and %d: %w", firstPort, firstPort+99, err)
}

func httpsOn(v string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "on", "true", "yes", "1":
		return true, nil
	case "off", "false", "no", "0":
		return false, nil
	}
	return false, fmt.Errorf("COTTA_HTTPS must be on or off, not %q", v)
}

// entrance is how the port people open is served.
type entrance struct {
	tls   *tls.Config // nil: plain HTTP
	local *tlsx.Local // nil: HTTPS is off, or the person's own certificate is used
}

// openEntrance sets up HTTPS from the environment.
func openEntrance(dataDir string) (entrance, error) {
	on, err := httpsOn(os.Getenv("COTTA_HTTPS"))
	if err != nil {
		return entrance{}, err
	}
	if !on {
		log.Printf("HTTPS is off: anyone on the network can read what is sent to Cotta, including your master passphrase")
		return entrance{}, nil
	}
	if cert, key := os.Getenv("COTTA_TLS_CERT"), os.Getenv("COTTA_TLS_KEY"); cert != "" || key != "" {
		own, err := tlsx.OpenOwn(cert, key, time.Now, log.Printf)
		if err != nil {
			return entrance{}, err
		}
		log.Printf("HTTPS uses your certificate, %s", cert)
		return entrance{tls: tlsx.Config(own.GetCertificate)}, nil
	}
	// update.sh always sets this one, if only to nothing.
	detected, set := os.LookupEnv("COTTA_HTTPS_DETECTED")
	if !set {
		detected = tlsx.Detect()
	}
	names, problems := tlsx.ParseNames(os.Getenv("COTTA_HTTPS_NAMES"), detected)
	for _, p := range problems {
		log.Printf("warning: %s", p)
	}
	local, err := tlsx.OpenLocal(dataDir, names, time.Now, log.Printf)
	if err != nil {
		return entrance{}, err
	}
	log.Printf("HTTPS uses Cotta's own certificate. Browsers warn until a device trusts it; get it from %s", tlsx.CAPath)
	log.Printf("SHA-256 fingerprint to compare before trusting it: %s", local.Fingerprint())
	return entrance{tls: tlsx.Config(local.GetCertificate), local: local}, nil
}

// handlers wraps the app for the port people open and for the plain HTTP
// port inside the container. access, if set, guards both.
func (e entrance) handlers(app http.Handler, access func(http.Handler) http.Handler) (public, plain http.Handler) {
	if e.local != nil {
		app = e.local.ServeCA(app)
	}
	if access != nil {
		app = access(app)
	}
	if e.tls == nil {
		return app, app
	}
	return tlsx.RequireHTTPS(app), app
}

func (e entrance) wrap(ln net.Listener) net.Listener {
	if e.tls == nil {
		return ln
	}
	return tlsx.Listen(ln, e.tls)
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		healthcheck(env("COTTA_PLAIN_ADDR", env("COTTA_ADDR", ":8080")))
	}
	if len(os.Args) > 1 && os.Args[1] == "fingerprint" {
		printFingerprint(env("COTTA_DATA", "data"))
	}
	if len(os.Args) > 1 && os.Args[1] == "setup-code" {
		printSetupCode(env("COTTA_DATA", "data"))
	}
	// Flags override the environment; handy for local development.
	addrFlag := flag.String("addr", os.Getenv("COTTA_ADDR"), "address to listen on (default: first free port from 8230 up)")
	dataFlag := flag.String("data", env("COTTA_DATA", "data"), "directory for the database")
	flag.Parse()
	addr, dataDir := *addrFlag, *dataFlag
	// A second port that is always plain HTTP, for a tunnel or health check
	// that reaches Cotta without crossing the network. Never publish it.
	plainAddr := os.Getenv("COTTA_PLAIN_ADDR")
	idle, err := time.ParseDuration(env("COTTA_IDLE_LOCK", "12h"))
	if err != nil || idle < time.Minute {
		log.Fatalf("COTTA_IDLE_LOCK must be a duration of at least 1m, e.g. 12h")
	}
	cfTeam, cfAud := os.Getenv("COTTA_CF_TEAM_DOMAIN"), os.Getenv("COTTA_CF_AUD")
	if (cfTeam == "") != (cfAud == "") {
		log.Fatalf("set both COTTA_CF_TEAM_DOMAIN and COTTA_CF_AUD, or neither")
	}

	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		log.Fatalf("creating data directory: %v", err)
	}
	door, err := openEntrance(dataDir)
	if err != nil {
		log.Fatalf("HTTPS: %v", err)
	}
	st, err := store.Open(filepath.Join(dataDir, "cotta.db"))
	if err != nil {
		log.Fatalf("opening database: %v", err)
	}
	defer st.Close()

	v := vault.New(st)
	setupCode, err := prepareSetupCode(dataDir, v, log.Printf)
	if err != nil {
		log.Fatalf("setup code: %v", err)
	}
	sessions := session.NewManager()
	a := &api.API{
		Store: st, Vault: v, Auth: auth.New(v, idle), SetupCode: setupCode, Sessions: sessions,
		Static: web.FS, Cloudflare: cfTeam != "",
	}
	var access func(http.Handler) http.Handler
	if cfTeam != "" {
		access = auth.NewCFAccess(cfTeam, cfAud).Middleware
		log.Printf("Cloudflare Access check is on: requests without a valid Access token are refused")
	} else {
		log.Printf("Cloudflare Access check is off: don't expose this port beyond a trusted network")
	}

	public, plain := door.handlers(a.Handler(), access)
	ln, err := listen(addr)
	if err != nil {
		log.Fatalf("server: %v", err)
	}
	var servers []*http.Server
	serve := func(ln net.Listener, h http.Handler) {
		srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, ErrorLog: tlsx.QuietLog()}
		servers = append(servers, srv)
		go func() {
			if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
				log.Fatalf("server: %v", err)
			}
		}()
	}
	serve(door.wrap(ln), public)
	log.Printf("Cotta listening on %s, data in %s", ln.Addr(), dataDir)
	if plainAddr != "" {
		pln, err := net.Listen("tcp", plainAddr)
		if err != nil {
			log.Fatalf("server: %v", err)
		}
		serve(pln, plain)
		log.Printf("plain HTTP for a tunnel and the health check on %s", pln.Addr())
	} else if _, port, err := net.SplitHostPort(ln.Addr().String()); err == nil {
		scheme := "http"
		if door.tls != nil {
			scheme = "https"
		}
		log.Printf("Open %s://localhost:%s", scheme, port)
	}
	if setupCode != nil {
		log.Printf("Setup code: %s (needed on the setup page to choose your master passphrase)", setupCode.Code())
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	log.Printf("shutting down; ending running sessions")
	sessions.CloseAll()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for _, srv := range servers {
		wg.Go(func() { srv.Shutdown(ctx) })
	}
	wg.Wait()
}
