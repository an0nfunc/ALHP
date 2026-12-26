package ownaddr

import (
	"net/netip"
	"testing"
)

func list(addrs ...string) *List {
	l := new(List)
	for _, addr := range addrs {
		l.add(netip.MustParseAddr(addr))
	}
	return l
}

func TestHide(t *testing.T) {
	t.Parallel()

	own := list("203.0.113.47", "2001:db8:12:3400:5054:ff:fe12:3456", "192.168.0.10", "fe80::1", "fd00::5", "127.0.0.1", "::1")
	for _, tt := range []struct{ name, text, want string }{
		{"nothing", "==> Starting build()...", "==> Starting build()..."},
		{"IPv4", "API rate limit exceeded for 203.0.113.47.", "API rate limit exceeded for <server>."},
		{"IPv4 with port", "203.0.113.47:443", "<server>:443"},
		{"IPv4 mapped", "::ffff:203.0.113.47", "::ffff:<server>"},
		{"IPv4 in a host name", "ip-203-0-113-47.example.net", "ip-<server>.example.net"},
		{"longer numbers", "1203.0.113.47 203.0.113.470", "1203.0.113.47 203.0.113.470"},
		{"other IPv4", "203.0.113.48 1.1.1.1 25.8.4.2", "203.0.113.48 1.1.1.1 25.8.4.2"},
		{"IPv6", "from 2001:db8:12:3400:5054:ff:fe12:3456 port", "from <server> port"},
		{"IPv6 with port", "read tcp [2001:db8:12:3400:5054:ff:fe12:3456]:57678->[2001:db8:ffff::1]:443",
			"read tcp [<server>]:57678->[2001:db8:ffff::1]:443"},
		{"IPv6 with port, no brackets", "2001:db8:12:3400:5054:ff:fe12:3456:57678", "<server>:57678"},
		{"IPv6 upper case", "2001:DB8:12:3400:5054:FF:FE12:3456", "<server>"},
		{"IPv6 written out", "2001:0db8:0012:3400:5054:00ff:fe12:3456", "<server>"},
		{"IPv6 of another device", "2001:db8:12:3400::1/64", "<server>/64"},
		{"the network", "2001:db8:12:3400::/64", "<server>/64"},
		{"IPv6 at the end of a sentence", "no route to 2001:db8:12:3400::1:", "no route to <server>:"},
		{"other network", "2001:db8:12:3401::1", "2001:db8:12:3401::1"},
		{"no address", "2001:db8 std::vector 2001::Foo 20:01:0d", "2001:db8 std::vector 2001::Foo 20:01:0d"},
		{"several", "203.0.113.47 203.0.113.47\n2001:db8:12:3400::2", "<server> <server>\n<server>"},
		{"private and local", "192.168.0.10 fe80::1 fd00::5 127.0.0.1 ::1", "192.168.0.10 fe80::1 fd00::5 127.0.0.1 ::1"},
		{"IPv4 in color", "inet \x1b[1;35m203.0.113.47\x1b[0m/8", "inet \x1b[1;35m<server>\x1b[0m/8"},
		{"IPv6 in color", "inet6 \x1b[1;94m2001:db8:12:3400::1\x1b[0m/64", "inet6 \x1b[1;94m<server>\x1b[0m/64"},
		{"attached to a word", "IP_203.0.113.47_ v203.0.113.47a", "IP_<server>_ v<server>a"},
	} {
		if got := string(own.Hide([]byte(tt.text))); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestHideKeepsOldAddresses(t *testing.T) {
	t.Parallel()

	l := list("203.0.113.47", "2001:db8:1::1")
	l.add(netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("2001:db8:2::1"))
	text := "203.0.113.47 198.51.100.7 2001:db8:1::9 2001:db8:2::9"
	if got, want := string(l.Hide([]byte(text))), "<server> <server> <server> <server>"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestHideWithoutAddresses(t *testing.T) {
	t.Parallel()

	const text = "203.0.113.47 2001:db8:1::1"
	if got := string(new(List).Hide([]byte(text))); got != text {
		t.Errorf("got %q", got)
	}
}

func TestRefresh(t *testing.T) {
	t.Parallel()

	l := new(List)
	// an address as a name needs no DNS, and a failing lookup must not lose the rest
	if next := l.refresh(t.Context(), []string{"name.invalid", "203.0.113.47"}); next != retryInterval {
		t.Errorf("after a failed lookup: again in %s", next)
	}
	if got := string(l.Hide([]byte("203.0.113.47"))); got != Placeholder {
		t.Errorf("got %q", got)
	}
	if next := l.refresh(t.Context(), []string{"203.0.113.47"}); next != refreshInterval {
		t.Errorf("after a lookup: again in %s", next)
	}
}
