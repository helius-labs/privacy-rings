package server

import "testing"

func TestParseVsockPort(t *testing.T) {
	port, err := parseVsockPort("3001")
	if err != nil || port != 3001 {
		t.Fatalf("got (%d, %v), want (3001, nil)", port, err)
	}
	for _, bad := range []string{"", "0", "03001", "-1", "abc", "4294967296"} {
		if _, err := parseVsockPort(bad); err == nil {
			t.Fatalf("bad vsock port %q was accepted", bad)
		}
	}
}

func TestListenProverTCPAndBadVsock(t *testing.T) {
	ln, err := listenProver("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()

	if ln, err := listenProver("vsock:0"); err == nil {
		_ = ln.Close()
		t.Fatal("vsock:0 was accepted")
	}
}
