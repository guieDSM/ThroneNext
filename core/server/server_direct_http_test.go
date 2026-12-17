package main

import (
	"ThroneCore/gen"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDirectHttpGetLoopbackAndHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("x-hwid"); got != "test-hwid-123" {
			t.Fatalf("expected x-hwid header, got %q", got)
		}
		if got := r.Header.Get("User-Agent"); got != "Throne/1.0.1" {
			t.Fatalf("expected User-Agent header, got %q", got)
		}
		w.Header().Set("X-Hwid-Active", "true")
		_, _ = w.Write([]byte("vless://ok"))
	}))
	defer srv.Close()

	resp := executeDirectHttpGet(context.Background(), &gen.DirectHttpGetReq{
		Url: To(srv.URL),
		Headers: []*gen.HttpHeader{
			{Name: To("User-Agent"), Value: To("Throne/1.0.1")},
			{Name: To("x-hwid"), Value: To("test-hwid-123")},
		},
		TimeoutMs: To(int32(5000)),
	})
	if resp.GetError() != "" {
		t.Fatalf("unexpected error: %s", resp.GetError())
	}
	if resp.GetStatusCode() != 200 {
		t.Fatalf("expected 200, got %d", resp.GetStatusCode())
	}
	if string(resp.GetBody()) != "vless://ok" {
		t.Fatalf("unexpected body: %q", string(resp.GetBody()))
	}
	foundHdr := false
	for _, h := range resp.GetHeaders() {
		if h.GetName() == "X-Hwid-Active" && h.GetValue() == "true" {
			foundHdr = true
		}
	}
	if !foundHdr {
		t.Fatalf("expected X-Hwid-Active header in response")
	}
}

func TestIsUsableDirectIPFiltersFakeIP(t *testing.T) {
	if isUsableDirectIP(net.ParseIP("198.18.0.5")) {
		t.Fatal("FakeIP 198.18.x.x must be filtered")
	}
	if isUsableDirectIP(net.ParseIP("198.19.255.1")) {
		t.Fatal("FakeIP 198.19.x.x must be filtered")
	}
	if !isUsableDirectIP(net.ParseIP("158.160.35.73")) {
		t.Fatal("public IP must be accepted")
	}
}
