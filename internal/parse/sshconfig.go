package parse

// Reading an OpenSSH client config (ssh_config(5)) into the servers it names.
// Nothing it mentions is ever run or opened.

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// ConfigServer is one server found in a config.
type ConfigServer struct {
	Name         string // the alias; unique in a Config
	User         string // "" = the config doesn't say
	Host         string
	Port         int
	Via          string // Name of the server it is reached through; "" = directly
	IdentityFile string // file name only, to be mentioned
	Problem      string // why it can't be imported; Host and Port may then be unset
}

type Config struct {
	Servers  []ConfigServer
	Warnings []string
}

const (
	MaxConfigBytes   = 512 << 10
	MaxConfigServers = 500
	maxRouteServers  = 4 // as many as one connection can have, the last included
	maxAliasBytes    = 100
	maxPatterns      = 5000
	maxWildcardBytes = 4000 // keeps matching quick however the patterns are written
	maxWarnings      = 40
)

var (
	errTooManyServers  = fmt.Errorf("that file names more than %d servers. Import it in smaller parts", MaxConfigServers)
	errTooManyPatterns = errors.New("that file has too many Host patterns to read. Import it in smaller parts")
)

const (
	reasonLoop      = "These servers would connect through each other in a circle."
	reasonTooLong   = "Too many servers in a row. A connection can have at most 4, counting the last one."
	reasonTwoRoutes = "It would need %s to be reached two different ways. Give %[1]s one ProxyJump in the config, or set it up in Cotta afterwards."
)

type setting struct {
	set   bool
	value string
	bad   string // why the line couldn't be used
}

type options struct {
	hostName, user, port, identity setting
	// ssh takes whichever of ProxyJump and ProxyCommand comes first.
	proxy     setting
	isCommand bool
}

type block struct {
	always   bool
	patterns []string
	options
	skippedAt int // line of a Match block, whose options are not used
}

// ParseSSHConfig reads the text of a client config.
func ParseSSHConfig(text string) (*Config, error) {
	if len(text) > MaxConfigBytes {
		return nil, fmt.Errorf("that is more than %d KB, too big for an SSH config", MaxConfigBytes>>10)
	}
	text = strings.TrimPrefix(text, "\uFEFF")
	if strings.TrimSpace(text) == "" {
		return nil, ErrEmpty
	}
	if strings.ContainsRune(text, 0) {
		return nil, errors.New("that isn't a plain text file. An SSH config saved as UTF-8 is needed")
	}
	r := &resolver{
		isAlias: map[string]bool{},
		known:   map[string]options{},
		nodes:   map[nodeKey]*node{},
		byList:  map[listedKey]*node{},
	}
	if err := r.read(text); err != nil {
		return nil, err
	}
	var found []*node
	for _, alias := range r.aliases {
		o := r.options(alias)
		n := r.node(alias, o.user.value, portOf(o))
		if r.err != nil {
			return nil, r.err
		}
		found = append(found, n)
	}
	servers := assemble(found)
	if len(servers) > MaxConfigServers {
		return nil, errTooManyServers
	}
	if r.extraWarnings > 0 {
		r.warnings = append(r.warnings, fmt.Sprintf("%d more warnings like these aren't shown.", r.extraWarnings))
	}
	return &Config{Servers: servers, Warnings: r.warnings}, nil
}

type resolver struct {
	blocks        []*block
	aliases       []string
	isAlias       map[string]bool
	known         map[string]options
	nodes         map[nodeKey]*node
	byList        map[listedKey]*node
	err           error
	warnings      []string
	extraWarnings int
}

func (r *resolver) warn(format string, a ...any) {
	if len(r.warnings) >= maxWarnings {
		r.extraWarnings++
		return
	}
	r.warnings = append(r.warnings, fmt.Sprintf(format, a...))
}

// ---- lines ----

func (r *resolver) read(text string) error {
	cur := &block{always: true}
	r.blocks = []*block{cur}
	patterns, wildcardBytes := 0, 0
	line := 0
	for rest := text; rest != ""; {
		var s string
		s, rest, _ = strings.Cut(rest, "\n")
		line++
		s = strings.Trim(s, " \t\r\f")
		if s == "" || s[0] == '#' {
			continue
		}
		end := strings.IndexAny(s, " \t=")
		if end < 0 {
			end = len(s)
		}
		keyword, value := strings.ToLower(s[:end]), strings.TrimLeft(s[end:], " \t")
		if v, ok := strings.CutPrefix(value, "="); ok {
			value = strings.TrimLeft(v, " \t")
		}
		if !isKeyword(keyword) {
			r.warn("Line %d couldn't be read.", line)
			continue
		}
		args, ok := splitArgs(value)

		switch keyword {
		case "host":
			cur = &block{}
			if !ok || len(args) == 0 {
				r.warn("Line %d: this Host line couldn't be read, so the settings under it were left out.", line)
				continue // cur matches nothing
			}
			r.blocks = append(r.blocks, cur)
			for _, p := range args {
				if p == "" {
					continue
				}
				if patterns++; patterns > maxPatterns {
					return errTooManyPatterns
				}
				cur.patterns = append(cur.patterns, p)
				if strings.ContainsAny(p, "*?") {
					if wildcardBytes += len(p); wildcardBytes > maxWildcardBytes {
						return errTooManyPatterns
					}
				} else if p[0] != '!' && !r.isAlias[p] {
					if len(r.aliases) == MaxConfigServers {
						return errTooManyServers
					}
					r.isAlias[p] = true
					r.aliases = append(r.aliases, p)
				}
			}
		case "match":
			cur = &block{skippedAt: line} // not in r.blocks, so it applies to nothing
			r.warn("Line %d: Match blocks can't be followed, so the settings in this one were left out.", line)
		case "include":
			r.warn("Line %d: Include wasn't followed. Import that file separately. Settings it shares with these servers, such as a jump host, are missing here.", line)
		case "hostname", "user", "port", "identityfile", "proxyjump", "proxycommand":
			v := setting{set: true}
			switch {
			case keyword == "proxycommand":
				v.value = value // a shell command: taken as written
			case !ok || len(args) != 1 || args[0] == "":
				v.bad = fmt.Sprintf("Line %d of the config couldn't be read.", line)
				r.warn("Line %d couldn't be read.", line)
			default:
				v.value = args[0]
			}
			if keyword == "proxycommand" && value == "" {
				v.bad = fmt.Sprintf("Line %d of the config couldn't be read.", line)
				r.warn("Line %d couldn't be read.", line)
			}
			if cur.skippedAt > 0 && strings.HasPrefix(keyword, "proxy") && !strings.EqualFold(v.value, "none") {
				r.warn("The Match block on line %d sets a jump host. Check how the servers it covers connect before adding them.", cur.skippedAt)
				cur.skippedAt = -1 // said once
				continue
			}
			cur.put(keyword, v)
		}
	}
	return nil
}

func (b *block) put(keyword string, v setting) {
	var at *setting
	switch keyword {
	case "hostname":
		at = &b.hostName
	case "user":
		at = &b.user
	case "port":
		at = &b.port
	case "identityfile":
		at = &b.identity
	default:
		at = &b.proxy
		if !at.set {
			b.isCommand = keyword == "proxycommand"
		}
	}
	if !at.set {
		*at = v
	}
}

func isKeyword(s string) bool {
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return s != ""
}

// splitArgs splits a line's value as OpenSSH does: quotes group, a backslash
// escapes a quote, a backslash or a space, and # starts a comment. It reports
// false for a quote that is never closed.
func splitArgs(s string) ([]string, bool) {
	var out []string
	for i := 0; i < len(s); {
		if s[i] == ' ' || s[i] == '\t' {
			i++
			continue
		}
		if s[i] == '#' {
			break
		}
		var word strings.Builder
		var quote byte
		for ; i < len(s); i++ {
			c := s[i]
			if c == '\\' && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\'' || s[i+1] == '\\' || (quote == 0 && s[i+1] == ' ')) {
				i++
				word.WriteByte(s[i])
				continue
			}
			if quote == 0 && (c == ' ' || c == '\t') {
				break
			}
			switch {
			case quote == 0 && (c == '"' || c == '\''):
				quote = c
			case c == quote:
				quote = 0
			default:
				word.WriteByte(c)
			}
		}
		if quote != 0 {
			return out, false
		}
		out = append(out, word.String())
	}
	return out, true
}

// ---- which settings apply to a name ----

// globMatch matches * and ? as ssh_config patterns do.
func globMatch(pattern, s string) bool {
	p, i, star, mark := 0, 0, -1, 0
	for i < len(s) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, i
			p++
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == s[i]):
			p++
			i++
		case star >= 0:
			mark++
			p, i = star+1, mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

func (b *block) matches(name string) bool {
	if b.always {
		return true
	}
	found := false
	for _, p := range b.patterns {
		negated := p[0] == '!'
		if negated {
			p = p[1:]
		}
		var hit bool
		if strings.ContainsAny(p, "*?") {
			hit = globMatch(p, name)
		} else {
			hit = p == name
		}
		if hit && negated {
			return false
		}
		found = found || hit
	}
	return found
}

// options gathers what applies to a name: for each setting, the first value.
func (r *resolver) options(name string) options {
	if o, ok := r.known[name]; ok {
		return o
	}
	var o options
	if len(name) > maxAliasBytes {
		return o // refused by build; not worth matching against every pattern
	}
	for _, b := range r.blocks {
		if !b.matches(name) {
			continue
		}
		if !o.hostName.set {
			o.hostName = b.hostName
		}
		if !o.user.set {
			o.user = b.user
		}
		if !o.port.set {
			o.port = b.port
		}
		if !o.identity.set {
			o.identity = b.identity
		}
		if !o.proxy.set {
			o.proxy, o.isCommand = b.proxy, b.isCommand
		}
	}
	r.known[name] = o
	return o
}

func portOf(o options) int {
	if !o.port.set {
		return 22
	}
	p, err := strconv.Atoi(o.port.value)
	if err != nil || p < 1 || p > 65535 {
		return 0
	}
	return p
}

// ---- servers and their routes ----

type nodeKey struct {
	name, user string
	port       int
}

type listedKey struct {
	nodeKey
	via string // sig of the server before it
}

// node is one server as it has to be saved.
type node struct {
	alias    string // "" when the config has no entry of its own for it
	label    string // how problems refer to it
	user     string
	host     string
	port     int
	identity string
	via      *node
	depth    int    // servers in the connection, this one included
	sig      string // tells apart servers and the ways to them
	problem  string
	reason   string // the problem at its root, without "Goes through"
	busy     bool   // its route is being worked out
}

func (n *node) fail(reason string) { n.problem, n.reason = reason, reason }

// build makes a server without its route. userAs and port are what a jump list
// or the config gives; port 0 is a port that couldn't be read.
func (r *resolver) build(name, user string, port int) *node {
	o := r.options(name)
	n := &node{label: name, user: user, host: name, port: port, depth: 1}
	if r.isAlias[name] && user == o.user.value && port == portOf(o) {
		n.alias = name
	}
	if o.identity.set && !strings.EqualFold(o.identity.value, "none") {
		n.identity = o.identity.value[strings.LastIndexAny(o.identity.value, `/\`)+1:]
	}
	if len(name) > maxAliasBytes || strings.ContainsFunc(name, unicode.IsControl) {
		n.fail("This name is too long or has characters that can't be used.")
		return n
	}
	for _, v := range []setting{o.hostName, o.user, o.port} {
		if v.bad != "" {
			n.fail(v.bad)
			return n
		}
	}
	if o.hostName.set {
		host, ok := expandHost(o.hostName.value, name)
		if !ok {
			n.fail("HostName uses a % code or variable that Cotta can't fill in.")
			return n
		}
		n.host = host
	}
	n.host = strings.TrimSuffix(n.host, ".")
	switch {
	case !validHost(n.host):
		n.fail("The host name doesn't look right.")
	case n.port == 0:
		n.fail("The port must be a number between 1 and 65535.")
	case n.user != "" && (!userRe.MatchString(n.user) || strings.Contains(n.user, "%") || strings.Contains(n.user, "${") || strings.ContainsFunc(n.user, unicode.IsControl)):
		n.fail("The user name doesn't look right.")
	}
	n.sign()
	return n
}

func (n *node) sign() {
	n.sig = fmt.Sprintf("%q %q %d", n.user, strings.ToLower(n.host), n.port)
	if n.via != nil {
		n.sig += " / " + n.via.sig
	}
}

// expandHost fills in %h and %% in a HostName.
func expandHost(s, name string) (string, bool) {
	if strings.Contains(s, "${") || len(s) > 512 {
		return "", false
	}
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			out.WriteByte(s[i])
			continue
		}
		i++
		switch {
		case i < len(s) && s[i] == 'h':
			out.WriteString(name)
		case i < len(s) && s[i] == '%':
			out.WriteByte('%')
		default:
			return "", false
		}
		if out.Len() > 512 {
			return "", false
		}
	}
	return out.String(), true
}

// node is the server for a name, with the route its own settings give it.
func (r *resolver) node(name, user string, port int) *node {
	key := nodeKey{name, user, port}
	if n := r.nodes[key]; n != nil {
		return n
	}
	n := r.build(name, user, port)
	r.nodes[key] = n
	r.bound()
	if n.problem == "" && r.err == nil {
		n.busy = true
		r.route(n, r.options(name))
		n.busy = false
	}
	return n
}

// listed is the server for a name reached the way a jump list says, through
// prev. Every list that names the same one the same way shares it.
func (r *resolver) listed(name, user string, port int, prev *node) *node {
	key := listedKey{nodeKey{name, user, port}, prev.sig}
	if n := r.byList[key]; n != nil {
		return n
	}
	n := r.build(name, user, port)
	r.byList[key] = n
	r.bound()
	if n.problem == "" {
		n.via, n.depth = prev, prev.depth+1
		n.sign()
	}
	return n
}

// bound stops the reading of a file that goes on naming new servers. The limit
// on what is listed is checked on the finished list, which can be shorter.
func (r *resolver) bound() {
	if len(r.nodes)+len(r.byList) > 4*MaxConfigServers {
		r.err = errTooManyServers
	}
}

type hop struct {
	name, user string
	port       int // 0 = as the config says
}

// route sets n.via from the ProxyJump or ProxyCommand that applies to it.
func (r *resolver) route(n *node, o options) {
	if !o.proxy.set {
		return
	}
	if o.proxy.bad != "" {
		n.fail(o.proxy.bad)
		return
	}
	var hops []hop
	if o.isCommand {
		if words, ok := splitArgs(o.proxy.value); ok && len(words) == 1 && strings.EqualFold(words[0], "none") {
			return
		}
		h, ok := proxyCommandHop(o.proxy.value)
		if !ok {
			n.fail("It connects with a ProxyCommand that Cotta can't follow.")
			return
		}
		hops = []hop{h}
	} else {
		if strings.EqualFold(o.proxy.value, "none") {
			return
		}
		items := strings.SplitN(o.proxy.value, ",", maxRouteServers)
		if len(items) >= maxRouteServers {
			n.fail(reasonTooLong)
			return
		}
		for _, item := range items {
			h, ok := parseHop(strings.TrimSpace(item))
			if !ok {
				n.fail("Its ProxyJump couldn't be read.")
				return
			}
			hops = append(hops, h)
		}
	}

	var prev *node
	for _, h := range hops {
		opts := r.options(h.name)
		user, port := h.user, h.port
		if user == "" {
			user = opts.user.value
		}
		if port == 0 {
			port = portOf(opts)
		}
		var next *node
		switch {
		case prev == nil:
			next = r.node(h.name, user, port)
		case r.isAlias[h.name] && user == opts.user.value && port == portOf(opts):
			// An entry of the config: the list has to agree with how it says to get there.
			next = r.node(h.name, user, port)
			if !next.busy && next.problem == "" && (next.via == nil || next.via.sig != prev.sig) {
				n.fail(fmt.Sprintf(reasonTwoRoutes, h.name))
				return
			}
		default:
			// The list says how to get there, whatever its own settings say.
			next = r.listed(h.name, user, port, prev)
		}
		if r.err != nil {
			return
		}
		switch {
		case next.busy || next.reason == reasonLoop:
			n.fail(reasonLoop)
			return
		case next.reason == reasonTooLong:
			n.fail(reasonTooLong)
			return
		case next.problem != "":
			n.problem = fmt.Sprintf("Goes through %s, which can't be added. %s", next.label, next.reason)
			n.reason = next.reason
			return
		}
		prev = next
	}
	if prev.depth+1 > maxRouteServers {
		n.fail(reasonTooLong)
		return
	}
	n.via, n.depth = prev, prev.depth+1
	n.sign()
}

// parseHop reads one item of a ProxyJump: [user@]host[:port] or an ssh:// URL.
func parseHop(s string) (hop, bool) {
	var h hop
	if len(s) > 6 && strings.EqualFold(s[:6], "ssh://") {
		s = strings.TrimSuffix(s[6:], "/")
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		h.user, s = s[:i], s[i+1:]
		if h.user == "" {
			return h, false
		}
	}
	port := ""
	switch {
	case strings.HasPrefix(s, "["):
		end := strings.IndexByte(s, ']')
		if end < 0 {
			return h, false
		}
		rest := s[end+1:]
		s = s[1:end]
		if rest != "" {
			var ok bool
			if port, ok = strings.CutPrefix(rest, ":"); !ok || port == "" {
				return h, false
			}
		}
	case strings.Count(s, ":") == 1:
		s, port, _ = strings.Cut(s, ":")
		if port == "" {
			return h, false
		}
	}
	if port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return h, false
		}
		h.port = p
	}
	h.name = s
	return h, s != "" && !strings.ContainsAny(s, " \t/%$")
}

// proxyCommandHop reads the "ssh -W %h:%p jump" form of a ProxyCommand, which
// means the same as ProxyJump. Anything it doesn't know is refused.
func proxyCommandHop(command string) (hop, bool) {
	words, ok := splitArgs(command)
	if !ok {
		return hop{}, false
	}
	if len(words) > 0 && words[0] == "exec" {
		words = words[1:]
	}
	if len(words) == 0 {
		return hop{}, false
	}
	if program := words[0][strings.LastIndexAny(words[0], `/\`)+1:]; program != "ssh" && program != "ssh.exe" {
		return hop{}, false
	}
	var dest, user string
	port, forwards := 0, false
	for i := 1; i < len(words); i++ {
		w := words[i]
		if len(w) < 2 || w[0] != '-' {
			if dest != "" {
				return hop{}, false
			}
			dest = w
			continue
		}
		for j := 1; j < len(w); j++ {
			c := w[j]
			if strings.IndexByte("46AaCqTtvxXNnk", c) >= 0 {
				continue
			}
			if strings.IndexByte("Wpli", c) < 0 {
				return hop{}, false
			}
			val := w[j+1:]
			if val == "" {
				if i+1 >= len(words) {
					return hop{}, false
				}
				i++
				val = words[i]
			}
			switch c {
			case 'W':
				if val != "%h:%p" && val != "[%h]:%p" {
					return hop{}, false
				}
				forwards = true
			case 'p':
				p, err := strconv.Atoi(val)
				if err != nil || p < 1 || p > 65535 {
					return hop{}, false
				}
				port = p
			case 'l':
				user = val
			}
			break
		}
	}
	h, ok := parseHop(dest)
	if user != "" {
		h.user = user
	}
	if port != 0 {
		h.port = port
	}
	return h, ok && forwards
}

// assemble lists the config's own entries, then the jump hosts it names without
// an entry, and gives each a name that no other has.
func assemble(found []*node) []ConfigServer {
	entry := map[string]*node{} // by signature
	for _, n := range found {
		if n.problem == "" && entry[n.sig] == nil {
			entry[n.sig] = n
		}
	}
	list := append([]*node(nil), found...)
	listed := map[*node]bool{}
	for _, n := range found {
		listed[n] = true
	}
	// Several servers naming the same jump host share one.
	same := func(n *node) *node {
		if listed[n] {
			return n
		}
		if e := entry[n.sig]; e != nil {
			return e
		}
		entry[n.sig] = n
		return n
	}
	for i := 0; i < len(list); i++ {
		n := list[i]
		if n.problem != "" || n.via == nil {
			continue
		}
		n.via = same(n.via)
		if !listed[n.via] {
			listed[n.via] = true
			list = append(list, n.via)
		}
	}

	names := map[*node]string{}
	taken := map[string]bool{}
	for _, n := range found {
		names[n] = n.label
		taken[n.label] = true
	}
	for _, n := range list[len(found):] {
		name := n.host
		if taken[name] && n.user != "" {
			name = n.user + "@" + n.host
		}
		if taken[name] {
			name += ":" + strconv.Itoa(n.port)
		}
		for base, i := name, 2; taken[name]; i++ {
			name = fmt.Sprintf("%s (%d)", base, i)
		}
		names[n] = name
		taken[name] = true
	}

	out := make([]ConfigServer, len(list))
	for i, n := range list {
		s := ConfigServer{Name: names[n], User: n.user, Host: n.host, Port: n.port, IdentityFile: n.identity, Problem: n.problem}
		if n.problem == "" && n.via != nil {
			s.Via = names[n.via]
		}
		out[i] = s
	}
	return out
}
