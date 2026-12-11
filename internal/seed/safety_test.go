package seed

import (
	"errors"
	"testing"
)

func TestCheckAddress(t *testing.T) {
	tests := []struct {
		name     string
		addr     string
		override bool
		wantErr  bool
		// wantNotLoopback is true when the error must be ErrNotLoopback (as
		// opposed to a syntax error).
		wantNotLoopback bool
	}{
		{name: "ipv4 loopback", addr: "http://127.0.0.1:8200"},
		{name: "ipv4 loopback other address in 127/8", addr: "http://127.8.9.10:8200"},
		{name: "localhost name", addr: "http://localhost:8200"},
		{name: "localhost upper case", addr: "http://LOCALHOST:8200"},
		{name: "localhost trailing dot", addr: "http://localhost.:8200"},
		{name: "localhost subdomain needs a lookup", addr: "https://bao.localhost:8200", wantErr: true, wantNotLoopback: true},
		{name: "ipv6 loopback", addr: "http://[::1]:8200"},
		{name: "no port", addr: "http://127.0.0.1"},
		{name: "surrounding whitespace", addr: "  http://127.0.0.1:8200\n"},

		{name: "public host name", addr: "https://bao.example.com:8200", wantErr: true, wantNotLoopback: true},
		{name: "private ip", addr: "http://10.0.0.5:8200", wantErr: true, wantNotLoopback: true},
		{name: "unspecified ip", addr: "http://0.0.0.0:8200", wantErr: true, wantNotLoopback: true},
		{name: "name that only looks local", addr: "http://localhost.example.com:8200", wantErr: true, wantNotLoopback: true},
		{name: "name that embeds a loopback ip", addr: "http://127.0.0.1.example.com:8200", wantErr: true, wantNotLoopback: true},
		{name: "kubernetes service name", addr: "http://openbao.openbao.svc:8200", wantErr: true, wantNotLoopback: true},
		{name: "userinfo trick", addr: "http://127.0.0.1@bao.example.com:8200", wantErr: true, wantNotLoopback: true},

		{name: "override allows public host", addr: "https://bao.example.com:8200", override: true},
		{name: "override still needs a scheme", addr: "bao.example.com:8200", override: true, wantErr: true},
		{name: "missing scheme", addr: "127.0.0.1:8200", wantErr: true},
		{name: "unsupported scheme", addr: "unix:///tmp/bao.sock", wantErr: true},
		{name: "empty", addr: "", wantErr: true},
		{name: "no host", addr: "http://:8200", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckAddress(tt.addr, tt.override)
			if (err != nil) != tt.wantErr {
				t.Fatalf("CheckAddress(%q, %v) error = %v, wantErr %v", tt.addr, tt.override, err, tt.wantErr)
			}
			if tt.wantNotLoopback && !errors.Is(err, ErrNotLoopback) {
				t.Fatalf("CheckAddress(%q) error = %v, want ErrNotLoopback", tt.addr, err)
			}
		})
	}
}

func TestIsLoopbackHost(t *testing.T) {
	for host, want := range map[string]bool{
		"localhost":       true,
		"a.b.localhost":   false, // would need the resolver to be trusted
		"127.0.0.1":       true,
		"::1":             true,
		"::1%lo0":         true,
		"notlocalhost":    false,
		"192.168.1.10":    false,
		"169.254.169.254": false,
		"":                false,
	} {
		if got := IsLoopbackHost(host); got != want {
			t.Errorf("IsLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}
}
