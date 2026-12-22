package tlsx

import (
	"crypto/tls"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Own is a certificate the person supplies.
type Own struct {
	certFile, keyFile string
	now               func() time.Time
	logf              func(string, ...any)

	mu      sync.Mutex
	cert    *tls.Certificate
	checked time.Time
	lastErr string
}

// OpenOwn loads a certificate and its key from two PEM files.
func OpenOwn(certFile, keyFile string, now func() time.Time, logf func(string, ...any)) (*Own, error) {
	if certFile == "" || keyFile == "" {
		return nil, errors.New("set both COTTA_TLS_CERT and COTTA_TLS_KEY, or neither")
	}
	o := &Own{certFile: certFile, keyFile: keyFile, now: now, logf: logf}
	if err := o.load(); err != nil {
		return nil, err
	}
	if end := o.cert.Leaf.NotAfter; now().After(end) {
		logf("warning: the certificate in %s ran out on %s", certFile, end.Format(time.DateOnly))
	}
	return o, nil
}

func (o *Own) load() error {
	o.checked = o.now()
	cert, err := tls.LoadX509KeyPair(o.certFile, o.keyFile)
	if err != nil {
		return fmt.Errorf("can't use the certificate in COTTA_TLS_CERT (%s) with the key in COTTA_TLS_KEY (%s): %w", o.certFile, o.keyFile, err)
	}
	o.cert = &cert
	return nil
}

// GetCertificate serves tls.Config. It looks at the files again at most once
// a minute, so a renewed certificate is picked up without a restart.
func (o *Own) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if since := o.now().Sub(o.checked); since >= time.Minute || since < 0 {
		msg := ""
		if err := o.load(); err != nil {
			msg = err.Error()
		}
		if msg != "" && msg != o.lastErr {
			o.logf("warning: keeping the certificate loaded earlier: %s", msg)
		}
		o.lastErr = msg
	}
	return o.cert, nil
}
