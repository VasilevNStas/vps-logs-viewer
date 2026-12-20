package redact

import "testing"

func TestString(t *testing.T) {
	in := "attempt from 203.0.113.10 key ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFake on 0.0.0.0:443"
	out := String(in)
	want := "attempt from <ip> key <ssh-key> on 0.0.0.0:443"
	if out != want {
		t.Fatalf("String() = %q, want %q", out, want)
	}
}
