package tlsx

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	caLife      = 20 * 365 * 24 * time.Hour
	serverLife  = 390 * 24 * time.Hour // browsers accept at most 397 days
	renewBefore = 30 * 24 * time.Hour
	// backdate lets devices whose clock runs a little behind connect.
	backdate = time.Hour
	// retryAfter spaces out attempts to renew when one didn't help.
	retryAfter = time.Hour

	// CAPath is where people download the authority's certificate.
	CAPath = "/cotta-ca.crt"
)

// Local is Cotta's own certificate authority and the server certificate it
// signed. It lives in the tls folder inside the data folder.
type Local struct {
	dir   string
	names Names
	now   func() time.Time
	logf  func(string, ...any)

	ca    *x509.Certificate
	caKey *ecdsa.PrivateKey

	mu      sync.Mutex
	cert    *tls.Certificate
	lastTry time.Time
}

// OpenLocal loads the authority from dataDir, creating it on first use, and
// makes sure there is a server certificate for the given names. An authority
// that exists but can't be used is an error: it is never replaced, because
// every device that trusts it would have to be set up again.
func OpenLocal(dataDir string, names Names, now func() time.Time, logf func(string, ...any)) (*Local, error) {
	l := &Local{dir: filepath.Join(dataDir, "tls"), now: now, logf: logf}
	some, err := l.anyFile()
	if err != nil {
		return nil, err
	}
	if !some {
		if err := l.createCA(dataDir, names); err != nil {
			return nil, fmt.Errorf("can't save Cotta's certificate authority in %s: %w. Check that the data folder is writable by the user Cotta runs as; update.sh sets that up", l.dir, err)
		}
		logf("made a new certificate authority in %s", l.dir)
	}
	if err := l.loadCA(); err != nil {
		return nil, err
	}
	l.names = l.usable(names)

	l.mu.Lock()
	defer l.mu.Unlock()
	reason := l.loadServer()
	if reason == "" {
		return l, nil
	}
	return l, l.issue(reason)
}

func (l *Local) path(name string) string { return filepath.Join(l.dir, name) }

func (l *Local) anyFile() (bool, error) {
	for _, name := range []string{"ca.crt", "ca.key", "server.pem"} {
		_, err := os.Stat(l.path(name))
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return false, fmt.Errorf("can't look for Cotta's certificate: %w", err)
		}
	}
	return false, nil
}

// createCA writes both files into a new folder and moves that into place, so
// an interruption can't leave half an authority behind.
func (l *Local) createCA(dataDir string, names Names) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := newSerial()
	if err != nil {
		return err
	}
	domains, nets := constraintsFor(names)
	now := l.now()
	tpl := &x509.Certificate{
		SerialNumber: serial,
		// The number tells authorities apart in a device's list.
		Subject:               pkix.Name{CommonName: fmt.Sprintf("Cotta local CA %X", serial.Bytes()[:4]), Organization: []string{"Cotta"}},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(caLife),
		KeyUsage:              x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,

		PermittedDNSDomainsCritical: true, // covers the addresses too
		PermittedDNSDomains:         domains,
		PermittedIPRanges:           nets,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		return err
	}
	keyPEM, err := encodeKey(key)
	if err != nil {
		return err
	}
	stage, err := os.MkdirTemp(dataDir, "tls-new-") // mode 0700
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage) // nothing is left there once it has moved
	if err := writeFile(filepath.Join(stage, "ca.key"), keyPEM, 0o600); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(stage, "ca.crt"), encodeCert(der), 0o644); err != nil {
		return err
	}
	os.Remove(l.dir) // only succeeds on an empty folder
	return os.Rename(stage, l.dir)
}

func (l *Local) loadCA() error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("Cotta's certificate authority in %s can't be used: %w. Nothing was changed. "+
			"Restore the tls folder in Cotta's data folder from a backup, or delete that folder and start Cotta again to make a new authority, which every device then has to trust anew. "+
			"COTTA_HTTPS=off starts Cotta without it", l.dir, fmt.Errorf(format, args...))
	}
	certPEM, err := os.ReadFile(l.path("ca.crt"))
	if err != nil {
		return bad("%w", err)
	}
	keyPEM, err := os.ReadFile(l.path("ca.key"))
	if err != nil {
		return bad("%w", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return bad("ca.crt or ca.key is damaged, or they don't belong together: %w", err)
	}
	key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || !pair.Leaf.IsCA {
		return bad("ca.crt and ca.key are not an authority made by Cotta")
	}
	now := l.now()
	if now.Before(pair.Leaf.NotBefore) || now.After(pair.Leaf.NotAfter) {
		return bad("it is valid from %s to %s, but this machine's clock says %s. Check the clock first",
			pair.Leaf.NotBefore.Format(time.DateOnly), pair.Leaf.NotAfter.Format(time.DateOnly), now.Format(time.DateOnly))
	}
	if st, err := os.Stat(l.path("ca.key")); err == nil && runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(l.path("ca.key"), 0o600); err != nil {
			l.logf("warning: other users of this machine may be able to read %s: %v", l.path("ca.key"), err)
		}
	}
	l.ca, l.caKey = pair.Leaf, key
	return nil
}

// usable drops the names the authority isn't allowed to vouch for: browsers
// would refuse a certificate containing even one of them.
func (l *Local) usable(n Names) Names {
	var out Names
	var left []string
	for _, d := range n.DNS {
		if domainAllowed(l.ca.PermittedDNSDomains, d) {
			out.DNS = append(out.DNS, d)
		} else {
			left = append(left, d)
		}
	}
	for _, ip := range n.IPs {
		if ipAllowed(l.ca.PermittedIPRanges, ip) {
			out.IPs = append(out.IPs, ip)
		} else {
			left = append(left, ip.String())
		}
	}
	if len(left) > 0 {
		l.logf("warning: the certificate does not cover %s: this certificate authority was made without permission to vouch for that. "+
			"Everything else keeps working. To include it, delete the tls folder in Cotta's data folder and start Cotta again; that makes a new authority, which every device then has to trust", strings.Join(left, ", "))
	}
	return out
}

// loadServer reads the saved server certificate. It returns why a new one is
// needed, or "".
func (l *Local) loadServer() string {
	raw, err := os.ReadFile(l.path("server.pem"))
	if errors.Is(err, fs.ErrNotExist) {
		return "there was none yet"
	}
	if err != nil {
		return "the saved one can't be read: " + err.Error()
	}
	pair, err := tls.X509KeyPair(raw, raw)
	if err != nil {
		return "the saved one is damaged: " + err.Error()
	}
	if pair.Leaf.CheckSignatureFrom(l.ca) != nil {
		return "the saved one was signed by another authority"
	}
	have := Names{DNS: pair.Leaf.DNSNames}
	for _, ip := range pair.Leaf.IPAddresses {
		a, _ := netip.AddrFromSlice(ip)
		have.IPs = append(have.IPs, a.Unmap())
	}
	if have.sort(); !have.equal(l.names) {
		return "the names or addresses changed"
	}
	l.cert = &pair
	if l.due() {
		return "the saved one runs out soon"
	}
	return ""
}

// due reports whether the current certificate needs replacing.
func (l *Local) due() bool {
	now := l.now()
	return now.Before(l.cert.Leaf.NotBefore) || now.After(l.cert.Leaf.NotAfter.Add(-renewBefore))
}

// issue makes a new server certificate and saves it. One that can't be saved
// is still used, and made again at the next start.
func (l *Local) issue(reason string) error {
	l.lastTry = l.now()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := newSerial()
	if err != nil {
		return err
	}
	end := l.now().Add(serverLife)
	if end.After(l.ca.NotAfter) {
		end = l.ca.NotAfter
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Cotta server", Organization: []string{"Cotta"}},
		NotBefore:             l.now().Add(-backdate),
		NotAfter:              end,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              l.names.DNS,
	}
	for _, ip := range l.names.IPs {
		tpl.IPAddresses = append(tpl.IPAddresses, ip.AsSlice())
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, l.ca, key.Public(), l.caKey)
	if err != nil {
		return fmt.Errorf("making the server certificate: %w", err)
	}
	keyPEM, err := encodeKey(key)
	if err != nil {
		return err
	}
	all := bytes.Join([][]byte{encodeCert(der), encodeCert(l.ca.Raw), keyPEM}, nil)
	pair, err := tls.X509KeyPair(all, all)
	if err != nil {
		return fmt.Errorf("making the server certificate: %w", err)
	}
	// Check it the way a browser will before relying on it.
	roots := x509.NewCertPool()
	roots.AddCert(l.ca)
	if _, err := pair.Leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: l.now()}); err != nil {
		return fmt.Errorf("the new server certificate doesn't check out: %w", err)
	}
	l.cert = &pair
	l.logf("made a new server certificate (%s), valid until %s, for %s", reason, end.Format(time.DateOnly), l.names)
	if err := writeFile(l.path("server.pem"), all, 0o600); err != nil {
		l.logf("warning: the server certificate could not be saved, so a new one is made at every start: %v", err)
	}
	return nil
}

// GetCertificate serves tls.Config. Renewal happens here, when a browser
// connects, so it needs no timer and works after the machine has slept.
func (l *Local) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if since := l.now().Sub(l.lastTry); l.due() && (since >= retryAfter || since < 0) {
		if err := l.issue("the last one runs out soon"); err != nil {
			l.logf("warning: could not renew the server certificate: %v", err)
		}
	}
	return l.cert, nil
}

// Fingerprint is the SHA-256 fingerprint of the authority's certificate, in
// the form devices show it.
func (l *Local) Fingerprint() string { return fingerprint(l.ca) }

func fingerprint(c *x509.Certificate) string {
	return strings.ReplaceAll(fmt.Sprintf("% X", sha256.Sum256(c.Raw)), " ", ":")
}

// SavedFingerprint reads the fingerprint of the authority in dataDir without
// touching anything.
func SavedFingerprint(dataDir string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(dataDir, "tls", "ca.crt"))
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return "", errors.New("ca.crt is damaged")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", err
	}
	return fingerprint(c), nil
}

// ServeCA answers CAPath with the authority's certificate (never its key)
// and passes everything else on. It needs no sign-in: a device has to get
// the certificate before it can sign in safely.
func (l *Local) ServeCA(next http.Handler) http.Handler {
	body := encodeCert(l.ca.Raw)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != CAPath || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-cache")
		w.Write(body)
	})
}

// newSerial returns a random serial number of exactly 16 bytes.
func newSerial() (*big.Int, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	raw[0] = raw[0]&0x7f | 0x40
	return new(big.Int).SetBytes(raw), nil
}

func encodeCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func encodeKey(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// writeFile replaces path in one move, so it is never half written.
func writeFile(path string, data []byte, mode fs.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".new-") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
