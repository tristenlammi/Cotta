package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"cotta/internal/sshx"
	"cotta/internal/store"
)

// A server can be reached through another saved one, its jump host, which may
// have a jump host itself. Cotta signs in to each in turn, over a connection
// made by the one before, with that server's own login and pinned key.

const maxRoute = 4 // servers in one connection, the last one included

// route lists the servers to sign in to on the way to h, which comes last. The
// message is for the person, and set when there is no usable way; the list is
// then as far as it got.
func route(h *store.Host, all []*store.Host) ([]*store.Host, string) {
	out := []*store.Host{h}
	for at := h; at.JumpHostID != nil; at = out[0] {
		i := slices.IndexFunc(all, func(x *store.Host) bool { return x.ID == *at.JumpHostID })
		if i < 0 {
			return out, at.Name + " connects through a server that no longer exists. Choose another."
		}
		if all[i].ID == at.ID {
			return out, "A server can't connect through itself."
		}
		loop := slices.ContainsFunc(out, func(x *store.Host) bool { return x.ID == all[i].ID })
		out = slices.Insert(out, 0, all[i])
		if loop {
			return out, "These servers would connect through each other in a circle: " + names(out, " → ") + "."
		}
	}
	if len(out) > maxRoute {
		return out, fmt.Sprintf("That's too many servers in a row: %s. A connection can have at most %d, counting the last one.", names(out, " → "), maxRoute)
	}
	return out, ""
}

// checkRoutes looks at every connection that would use h once h is saved.
func checkRoutes(h *store.Host, hosts func() ([]*store.Host, error)) (string, error) {
	if h.JumpHostID == nil {
		return "", nil // can only make them shorter
	}
	all, err := hosts()
	if err != nil {
		return "", err
	}
	for i, x := range all {
		if x.ID == h.ID {
			all[i] = h
		}
	}
	for _, x := range append([]*store.Host{h}, all...) {
		if on, msg := route(x, all); msg != "" && slices.Contains(on, h) {
			return msg, nil
		}
	}
	return "", nil
}

func names(hosts []*store.Host, sep string) string {
	out := make([]string, len(hosts))
	for i, h := range hosts {
		out[i] = h.Name
	}
	return strings.Join(out, sep)
}

func addrOf(h *store.Host) string { return net.JoinHostPort(h.Host, strconv.Itoa(h.Port)) }

func serverOf(h *store.Host) signinServer {
	return signinServer{ID: h.ID, Name: h.Name, Addr: h.User + "@" + addrOf(h)}
}

// failAt is fail for a problem with one server of possibly several.
func failAt(w http.ResponseWriter, h *store.Host, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"code": code, "error": msg, "server": serverOf(h)})
}

// login gets what is needed to sign in to h. typed is the password the person
// entered for this very server, if any. It reports false after writing an
// error response.
func (a *API) login(w http.ResponseWriter, h *store.Host, typed string) (sshx.Params, bool) {
	p := sshx.Params{Addr: addrOf(h), User: h.User, PinnedKey: h.HostKey, AnswerLimit: a.AnswerLimit}
	switch h.AuthType {
	case "key":
		if h.KeyID == nil {
			failAt(w, h, http.StatusUnprocessableEntity, "invalid", "This server's key was deleted. Edit the server to choose another.")
			return p, false
		}
		k, err := a.Store.GetKey(*h.KeyID)
		if err != nil {
			serverError(w, err)
			return p, false
		}
		pemBytes, err := a.Vault.Decrypt(purposeKey, k.PrivateEnc)
		if err != nil {
			serverError(w, err)
			return p, false
		}
		if p.Key, err = sshx.KeyAuth(pemBytes); err != nil {
			serverError(w, err)
			return p, false
		}
	case "password":
		pw, err := a.Vault.Decrypt(purposePassword, h.PasswordEnc)
		if err != nil {
			serverError(w, err)
			return p, false
		}
		p.Password = string(pw)
	default: // ask
		if typed == "" {
			failAt(w, h, http.StatusUnprocessableEntity, "password_required", "Enter the password for "+h.User+"@"+h.Host+".")
			return p, false
		}
		p.Password = typed
	}
	return p, true
}

// hopError says at which server a connection failed.
type hopError struct {
	host *store.Host
	via  *store.Host // the server before it, or nil
	err  error
}

func (e *hopError) Error() string { return e.host.Name + ": " + e.err.Error() }
func (e *hopError) Unwrap() error { return e.err }

func (e *hopError) viaName() string {
	if e.via == nil {
		return ""
	}
	return e.via.Name
}

// dialRoute signs in to hops in order. Closing the client it returns closes
// the connections to all of them.
func (a *API) dialRoute(ctx context.Context, s *signin, hops []*store.Host, logins []sshx.Params) (*ssh.Client, error) {
	var client *ssh.Client
	var via *store.Host
	for i, h := range hops {
		p := logins[i]
		p.Via = client
		p.Ask, p.Stalled = a.signins.asker(s, serverOf(h)), a.signins.stalled(s, serverOf(h))
		var err error
		if client, err = sshx.Dial(ctx, p); err != nil {
			return nil, &hopError{host: h, via: via, err: err}
		}
		via = h
	}
	return client, nil
}

// blame names the server that is the reason for e, and says what is wrong.
// It is for connections that failed before any sign-in was refused.
func (e *hopError) blame() (*store.Host, string) {
	if e.via == nil {
		return e.host, friendlyNetError(e.err)
	}
	var refused *ssh.OpenChannelError
	var netErr net.Error
	switch {
	case errors.As(e.err, &refused) && (refused.Reason == ssh.Prohibited || refused.Reason == ssh.UnknownChannelType):
		return e.via, "This server doesn't let you connect to " + e.host.Name + " through it. Its SSH settings have to allow TCP forwarding."
	case refused != nil:
		msg := e.via.Name + " couldn't connect to " + addrOf(e.host) + "."
		if said := sshx.CleanText(refused.Message, 300, false); said != "" {
			msg += " It said: " + said
		}
		return e.host, msg
	case errors.As(e.err, &netErr) && netErr.Timeout():
		return e.host, "No answer through " + e.via.Name + ". The server may be off, or not reachable from there."
	}
	return e.host, "Couldn't connect through " + e.via.Name + ": " + sshx.CleanText(e.err.Error(), 300, false)
}
