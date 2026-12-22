package tlsx

import (
	_ "embed"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
)

// Names is what a server certificate is valid for. Both lists are sorted and
// free of duplicates.
type Names struct {
	DNS []string
	IPs []netip.Addr
}

// tldFile is IANA's list of top-level domains, from
// https://data.iana.org/TLD/tlds-alpha-by-domain.txt
//
//go:embed tlds.txt
var tldFile string

var topLevel = func() map[string]bool {
	m := map[string]bool{}
	for line := range strings.Lines(tldFile) {
		if line = strings.TrimSpace(line); line != "" && line[0] != '#' {
			m[strings.ToLower(line)] = true
		}
	}
	return m
}()

var dnsName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ParseNames reads lists of names and addresses separated by commas or
// spaces. This machine itself (localhost) is always included. Entries that
// can't go into a certificate are left out and described in problems.
func ParseNames(lists ...string) (n Names, problems []string) {
	n.DNS = []string{"localhost"}
	n.IPs = []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback()}
	for _, f := range strings.FieldsFunc(strings.Join(lists, ","), func(r rune) bool { return strings.ContainsRune(", \t\r\n;", r) }) {
		if ip, err := netip.ParseAddr(strings.Trim(f, "[]")); err == nil {
			if ip = ip.Unmap().WithZone(""); !ip.IsUnspecified() {
				n.IPs = append(n.IPs, ip)
			}
			continue
		}
		name := strings.TrimSuffix(strings.ToLower(f), ".")
		switch {
		case len(name) > 253 || !dnsName.MatchString(name):
			problems = append(problems, "\""+f+"\" is not a name or address a certificate can hold. Use names like tower.local or 192.168.1.20, without https:// or a port")
		case topLevel[name]:
			// A certificate authority allowed to vouch for "dev" could vouch
			// for every website ending in .dev.
			problems = append(problems, "\""+name+"\" is also the ending of internet addresses (."+name+"), so it is left out of the certificate. Use "+name+".local or the machine's address")
		default:
			n.DNS = append(n.DNS, name)
		}
	}
	n.sort()
	return n, problems
}

func (n *Names) sort() {
	slices.Sort(n.DNS)
	n.DNS = slices.Compact(n.DNS)
	slices.SortFunc(n.IPs, netip.Addr.Compare)
	n.IPs = slices.Compact(n.IPs)
}

func (n Names) equal(o Names) bool {
	return slices.Equal(n.DNS, o.DNS) && slices.Equal(n.IPs, o.IPs)
}

func (n Names) String() string {
	all := slices.Clone(n.DNS)
	for _, ip := range n.IPs {
		all = append(all, ip.String())
	}
	return strings.Join(all, ", ")
}

// Detect lists this machine's host name and network addresses. Inside a
// container they are the container's own, which nobody opens; there
// update.sh passes the host's instead.
func Detect() string {
	var all []string
	if h, err := os.Hostname(); err == nil {
		h, _, _ = strings.Cut(strings.ToLower(h), ".")
		if dnsName.MatchString(h) {
			if !topLevel[h] {
				all = append(all, h)
			}
			all = append(all, h+".local")
		}
	}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && !p.Addr().IsLinkLocalUnicast() {
			all = append(all, p.Addr().String())
		}
	}
	return strings.Join(all, ",")
}

// localDomains and localNets are what every Cotta certificate authority may
// vouch for: names and addresses that only mean something on a private
// network. Nothing on the public internet can use them.
var (
	localDomains = []string{"localhost", "local", "lan", "home", "internal", "home.arpa", "localdomain"}
	localNets    = []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("100.64.0.0/10"), // carrier and Tailscale addresses
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
	}
)

// constraintsFor returns what a new authority may vouch for: everything
// local, plus exactly the names already known that fall outside that.
func constraintsFor(n Names) (domains []string, nets []*net.IPNet) {
	domains = slices.Clone(localDomains)
	for _, d := range n.DNS {
		if !domainAllowed(domains, d) {
			domains = append(domains, d)
		}
	}
	for _, p := range localNets {
		nets = append(nets, ipNet(p))
	}
	for _, ip := range n.IPs {
		if !ipAllowed(nets, ip) {
			nets = append(nets, ipNet(netip.PrefixFrom(ip, ip.BitLen())))
		}
	}
	return domains, nets
}

func ipNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

func domainAllowed(domains []string, name string) bool {
	return slices.ContainsFunc(domains, func(d string) bool {
		return name == d || strings.HasSuffix(name, "."+d)
	})
}

func ipAllowed(nets []*net.IPNet, ip netip.Addr) bool {
	return slices.ContainsFunc(nets, func(n *net.IPNet) bool { return n.Contains(ip.AsSlice()) })
}
