// Package ownaddr replaces the server's public addresses in text.
package ownaddr

import (
	"context"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	// Placeholder replaces an address.
	Placeholder = "<server>"

	refreshInterval = 10 * time.Minute
	retryInterval   = time.Minute
	lookupTimeout   = 10 * time.Second

	// networkBits is the part of an IPv6 address all of a network's devices share.
	networkBits = 64
	ipv6Groups  = 8
)

// List holds the public IPv4 addresses and IPv6 networks the server has had since the
// start. Old ones stay on it, since a running build may have seen them. The zero value
// hides nothing.
type List struct {
	mu       sync.RWMutex
	v4       []netip.Addr
	networks []netip.Prefix
	pattern  *regexp.Regexp
}

// Watch updates the list at once and then every refreshInterval until ctx ends. names
// returns host names of the server, which are the only way to learn an IPv4 address
// behind NAT.
func (l *List) Watch(ctx context.Context, names func() []string) {
	next := l.refresh(ctx, names())
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(next):
				next = l.refresh(ctx, names())
			}
		}
	}()
}

// refresh returns when to do it again.
func (l *List) refresh(ctx context.Context, names []string) time.Duration {
	l.AddInterfaces()

	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	next := refreshInterval
	for _, name := range names {
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
		if err != nil {
			log.Warningf("[LOG] unable to look up %s, its addresses may show up in build logs: %v", name, err)
			next = retryInterval
			continue
		}
		l.add(addrs...)
	}

	l.mu.RLock()
	defer l.mu.RUnlock()
	if len(names) > 0 && len(l.v4) == 0 {
		log.Warningf("[LOG] no public IPv4 address known from %s, it may show up in build logs", strings.Join(names, ", "))
	}
	return next
}

// AddInterfaces puts the addresses of the network interfaces on the list.
func (l *List) AddInterfaces() {
	interfaces, err := net.InterfaceAddrs()
	if err != nil {
		log.Warningf("[LOG] unable to read the server's addresses, they may show up in build logs: %v", err)
		return
	}
	addrs := make([]netip.Addr, 0, len(interfaces))
	for _, addr := range interfaces {
		if network, ok := addr.(*net.IPNet); ok {
			if parsed, ok := netip.AddrFromSlice(network.IP); ok {
				addrs = append(addrs, parsed)
			}
		}
	}
	l.add(addrs...)
}

// add puts the public ones of addrs on the list.
func (l *List) add(addrs ...netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	known := len(l.v4) + len(l.networks)
	for _, addr := range addrs {
		addr = addr.Unmap()
		if !addr.IsGlobalUnicast() || addr.IsPrivate() {
			continue
		}
		if addr.Is4() {
			if !slices.Contains(l.v4, addr) {
				l.v4 = append(l.v4, addr)
			}
			continue
		}
		if network, err := addr.WithZone("").Prefix(networkBits); err == nil && !slices.Contains(l.networks, network) {
			l.networks = append(l.networks, network)
		}
	}
	if len(l.v4)+len(l.networks) == known {
		return
	}
	log.Infof("[LOG] hiding %d IPv4 addresses and %d IPv6 networks in build output", len(l.v4), len(l.networks))

	forms := make([]string, 0, len(l.v4)+len(l.networks))
	for _, addr := range l.v4 {
		// reverse DNS names often contain the address with dashes. The digits around it
		// tell a longer number apart, which a word boundary can't do after a color code
		forms = append(forms, `[0-9]*`+strings.ReplaceAll(addr.String(), ".", `[.-]`)+`[0-9]*`)
	}
	for _, network := range l.networks {
		// only the first group, since the others can be written in several ways
		first, _, _ := strings.Cut(network.Addr().String(), ":")
		forms = append(forms, first+`:[0-9a-f:]+`)
	}
	l.pattern = regexp.MustCompile(`(?i)(?:` + strings.Join(forms, "|") + `)`)
}

// Hide returns text with the server's IPv4 addresses and every address in its IPv6
// networks replaced.
func (l *List) Hide(text []byte) []byte {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.pattern == nil {
		return text
	}
	return l.pattern.ReplaceAllFunc(text, func(match []byte) []byte {
		found := string(match)
		if strings.Contains(found, ":") {
			if n := l.ownIPv6(found); n > 0 {
				return append([]byte(Placeholder), match[n:]...)
			}
			return match
		}
		addr, err := netip.ParseAddr(strings.ReplaceAll(found, "-", "."))
		if err != nil || !slices.Contains(l.v4, addr) {
			return match
		}
		return []byte(Placeholder)
	})
}

// ownIPv6 returns how much of text is an address in one of the server's networks. What
// is left may be a port.
func (l *List) ownIPv6(text string) int {
	groups := strings.Split(text, ":")
	for n := min(len(groups), ipv6Groups); n > 1; n-- {
		candidate := strings.Join(groups[:n], ":")
		addr, err := netip.ParseAddr(candidate)
		if err != nil {
			continue
		}
		for _, network := range l.networks {
			if network.Contains(addr) {
				return len(candidate)
			}
		}
		return 0
	}
	return 0
}
