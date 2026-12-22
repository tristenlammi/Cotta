package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"cotta/internal/parse"
	"cotta/internal/store"
)

// Import from an SSH config: the file is read into a list of servers, the
// person picks from it, and what they picked is saved in one go. The text is
// neither stored nor logged.

type previewServer struct {
	Name         string `json:"name"`
	User         string `json:"user"` // "" = the config doesn't name one
	Host         string `json:"host"`
	Port         int    `json:"port"`
	Via          string `json:"via"`          // name of the server in this list it goes through
	IdentityFile string `json:"identityFile"` // file name only
	SavedID      *int64 `json:"savedId"`      // the saved server that is the same; null = none
	Problem      string `json:"problem"`      // why it can't be imported
}

func (a *API) previewImport(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Text string `json:"text"`
		User string `json:"user"` // for servers that don't name one
	}
	if !readJSON(w, r, &b) {
		return
	}
	cfg, err := parse.ParseSSHConfig(b.Text)
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, "unparseable", sentence(err.Error()))
		return
	}
	saved, err := a.Store.ListHosts()
	if err != nil {
		serverError(w, err)
		return
	}
	servers := make([]previewServer, len(cfg.Servers))
	for i, s := range cfg.Servers {
		servers[i] = previewServer{Name: s.Name, User: s.User, Host: s.Host, Port: s.Port, Via: s.Via, IdentityFile: s.IdentityFile, Problem: s.Problem}
	}
	markSaved(servers, saved, strings.TrimSpace(b.User))
	warnings := cfg.Warnings
	if warnings == nil {
		warnings = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"servers": servers, "warnings": warnings})
}

func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:] + "."
}

// markSaved fills in SavedID. A saved server is the same one when its host,
// port, user and way there all match.
func markSaved(servers []previewServer, saved []*store.Host, user string) {
	type address struct {
		host, user string
		port       int
	}
	key := func(host, user string, port int) address {
		return address{strings.ToLower(strings.TrimSuffix(host, ".")), user, port}
	}
	at := map[address][]*store.Host{}
	for _, h := range saved {
		k := key(h.Host, h.User, h.Port)
		at[k] = append(at[k], h)
	}
	index := map[string]int{}
	for i, s := range servers {
		index[s.Name] = i
	}
	done := map[int][]int64{}
	// ids lists the saved servers that are servers[i]. Routes are a few long at
	// most and never circular: the parser saw to that.
	var ids func(i int) []int64
	ids = func(i int) []int64 {
		if out, ok := done[i]; ok {
			return out
		}
		s := servers[i]
		u := s.User
		if u == "" {
			u = user
		}
		var via []int64
		if s.Via != "" {
			via = ids(index[s.Via])
		}
		var out []int64
		if s.Problem == "" {
			for _, h := range at[key(s.Host, u, s.Port)] {
				if s.Via == "" && h.JumpHostID == nil || s.Via != "" && h.JumpHostID != nil && slices.Contains(via, *h.JumpHostID) {
					out = append(out, h.ID)
				}
			}
		}
		done[i] = out
		return out
	}
	for i := range servers {
		if found := ids(i); len(found) > 0 {
			servers[i].SavedID = &found[0]
		}
	}
}

type importServer struct {
	Name       string `json:"name"`
	User       string `json:"user"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Via        string `json:"via"`        // name of another server in the request
	JumpHostID *int64 `json:"jumpHostId"` // or a saved server to go through
}

type importBody struct {
	Servers  []importServer `json:"servers"`
	AuthType string         `json:"authType"` // "key" | "ask", for all of them
	KeyID    *int64         `json:"keyId"`
	Group    string         `json:"group"`
}

func (a *API) importHosts(w http.ResponseWriter, r *http.Request) {
	var b importBody
	if !readJSON(w, r, &b) {
		return
	}
	invalid := func(msg string) { fail(w, http.StatusUnprocessableEntity, "invalid", msg) }
	switch {
	case len(b.Servers) == 0:
		invalid("Choose at least one server to add.")
		return
	case len(b.Servers) > parse.MaxConfigServers:
		invalid(fmt.Sprintf("At most %d servers can be added at once.", parse.MaxConfigServers))
		return
	case b.AuthType != "key" && b.AuthType != "ask":
		invalid("Choose how to sign in.")
		return
	}
	order, msg := jumpsFirst(b.Servers)
	if msg != "" {
		invalid(msg)
		return
	}
	saved, err := a.Store.ListHosts()
	if err != nil {
		serverError(w, err)
		return
	}
	isSaved := map[int64]bool{}
	for _, h := range saved {
		isSaved[h.ID] = true
	}

	// Each is checked as a server added by hand is, among the saved ones and
	// those before it, which stand under the numbers CreateHosts knows them by.
	var added []*store.Host
	among := func() ([]*store.Host, error) { return append(slices.Clone(saved), added...), nil }
	number := map[string]int64{}
	for _, i := range order {
		s := b.Servers[i]
		named := strings.TrimSpace(s.Name)
		if named == "" {
			named = strings.TrimSpace(s.Host)
		}
		var jump *int64
		switch {
		case s.Via != "":
			n := number[s.Via]
			jump = &n
		case s.JumpHostID != nil:
			if !isSaved[*s.JumpHostID] {
				invalid(named + ": the server it connects through no longer exists.")
				return
			}
			jump = s.JumpHostID
		}
		raw := json.RawMessage("null")
		if jump != nil {
			raw = json.RawMessage(strconv.FormatInt(*jump, 10))
		}
		h := &store.Host{ID: -int64(len(added) + 1)}
		msg, err := a.applyAmong(h, &hostInput{
			Name: s.Name, User: s.User, Host: s.Host, Port: s.Port,
			AuthType: b.AuthType, KeyID: b.KeyID, Group: &b.Group, JumpHostID: raw,
		}, among)
		if err != nil {
			serverError(w, err)
			return
		}
		if msg != "" {
			invalid(named + ": " + msg)
			return
		}
		added = append(added, h)
		number[s.Name] = h.ID
	}
	if err := a.Store.CreateHosts(added); err != nil {
		serverError(w, err)
		return
	}
	out := make([]hostJSON, len(added))
	for i, h := range added {
		out[i] = toHostJSON(h)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"servers": out})
}

// jumpsFirst orders the request so that each server comes after the one it goes
// through.
func jumpsFirst(servers []importServer) ([]int, string) {
	index := map[string]int{}
	for i, s := range servers {
		if s.Name == "" {
			continue // nothing can name it in "via"
		}
		if _, twice := index[s.Name]; twice {
			return nil, "Two of the servers are called " + s.Name + "."
		}
		index[s.Name] = i
	}
	var order []int
	placed, waiting := make([]bool, len(servers)), make([]bool, len(servers))
	var place func(i int) string
	place = func(i int) string {
		s := servers[i]
		if placed[i] {
			return ""
		}
		if waiting[i] {
			return s.Name + ": these servers would connect through each other in a circle."
		}
		waiting[i] = true
		if s.Via != "" {
			j, ok := index[s.Via]
			if !ok {
				return s.Name + ": it connects through " + s.Via + ", which isn't among the servers to add."
			}
			if msg := place(j); msg != "" {
				return msg
			}
		}
		placed[i] = true
		order = append(order, i)
		return ""
	}
	for i := range servers {
		if msg := place(i); msg != "" {
			return nil, msg
		}
	}
	return order, ""
}
