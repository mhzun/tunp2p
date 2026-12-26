package netcore

import (
	"bytes"
	"strings"
	"testing"

	"tunp2p/core/internal/cryptox"
)

func TestHeartbeatRoundTrip(t *testing.T) {
	want := heartbeat{kind: hbReply, txCount: 1 << 40, rxCount: 9, sentUS: 1_730_000_000_123_456}
	got, err := parseHeartbeat(want.encode())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got != want {
		t.Fatalf("round trip: got %+v, want %+v", got, want)
	}
}

func TestHeartbeatRejectsBadFrames(t *testing.T) {
	good := heartbeat{kind: hbRequest}.encode()
	if _, err := parseHeartbeat(good[:len(good)-1]); err == nil {
		t.Error("truncated heartbeat accepted")
	}
	unknown := append([]byte(nil), good...)
	unknown[0] = 7
	if _, err := parseHeartbeat(unknown); err == nil {
		t.Error("unknown heartbeat kind accepted")
	}
}

func TestBroadcastRoundTrip(t *testing.T) {
	payload := []byte("红警 2 开局")
	b := newBroadcast(payload)
	got, err := parseBroadcast(b.encode())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got.ttl != b.ttl || got.id != b.id || !bytes.Equal(got.payload, payload) {
		t.Fatalf("round trip: got %+v", got)
	}
	if _, err := parseBroadcast(b.encode()[:broadcastHead-1]); err == nil {
		t.Error("short broadcast accepted")
	}
}

func TestBroadcastIDsDiffer(t *testing.T) {
	if newBroadcast([]byte("a")).id == newBroadcast([]byte("a")).id {
		t.Fatal("two broadcasts share an id, flooding would stop after one hop")
	}
}

func TestMessageRoundTrip(t *testing.T) {
	text := "阿豪: 6112 端口已经监听，来" // non-ASCII on purpose: the length is in bytes
	kind, got, err := decodeMessage(mustEncode(t, msgNotice, text))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if kind != msgNotice || got != text {
		t.Fatalf("round trip: kind %d text %q", kind, got)
	}
}

func TestMessageRejectsBadInput(t *testing.T) {
	if _, _, err := decodeMessage([]byte{msgChat, 0}); err == nil {
		t.Error("truncated message header accepted")
	}
	if _, _, err := decodeMessage([]byte{msgChat, 0, 5, 'h', 'i'}); err == nil {
		t.Error("length mismatch accepted")
	}
	if _, _, err := decodeMessage([]byte{9, 0, 0}); err == nil {
		t.Error("unknown message kind accepted")
	}
	if _, err := encodeMessage(msgChat, strings.Repeat("x", maxMessageText+1)); err == nil {
		t.Error("overlong message accepted")
	}
}

func mustEncode(t *testing.T, kind byte, text string) []byte {
	t.Helper()
	b, err := encodeMessage(kind, text)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return b
}

func TestRelayTargetRoundTrip(t *testing.T) {
	var id cryptox.ShortID
	copy(id[:], bytes.Repeat([]byte{0xab}, 8))
	inner := []byte("an already sealed frame, untouched")
	target, got, err := decodeRelayTarget(encodeRelayTarget(id, inner))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if target != id || !bytes.Equal(got, inner) {
		t.Fatalf("round trip: target %v inner %q", target, got)
	}
	if _, _, err := decodeRelayTarget(id[:]); err == nil {
		t.Error("relay body with no inner frame accepted")
	}
}
