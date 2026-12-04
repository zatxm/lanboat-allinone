package native

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"
)

func TestQUICReassemblesReorderedReceiveWindow(t *testing.T) {
	const fragment = 768
	want := make([]byte, quicStreamWindow)
	rand.Read(want)
	c := &quicConn{
		server: true, receiveMax: quicConnWindow, peerLimits: [2]uint64{128, 16},
		streams: make(map[uint64]*quicStream), accept: make(chan *quicStream, 2),
		wake: make(chan struct{}, 1),
	}
	// Half of the window arrives first, with ordinary packet-sized holes.
	for _, parity := range []int{1, 0} {
		for offset := parity * fragment; offset < len(want); offset += 2 * fragment {
			end := min(len(want), offset+fragment)
			if err := c.receiveStream(0, uint64(offset), want[offset:end], end == len(want)); err != nil {
				t.Fatalf("receiving offset %d: %v", offset, err)
			}
		}
		if parity == 1 {
			// A separate stream on the same session can make progress while data is missing.
			if err := c.receiveStream(4, 0, []byte("parallel"), true); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(c.streams[4])
			if err != nil || string(got) != "parallel" {
				t.Fatal(string(got), err)
			}
		}
	}
	got, err := io.ReadAll(c.streams[0])
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("reassembled %d of %d bytes: %v", len(got), len(want), err)
	}
}

func TestQUICReassemblyOverlapsAndPartialReads(t *testing.T) {
	var b quicBuffer
	b.position = 4094
	if err := b.put(4096, []byte("cde")); err != nil {
		t.Fatal(err)
	}
	read := make([]byte, 4)
	if n := b.read(read); n != 0 {
		t.Fatal("read past a missing prefix")
	}
	if err := b.put(4095, []byte("bcd")); err != nil {
		t.Fatal(err)
	}
	if err := b.put(4098, []byte("XY")); err == nil {
		t.Fatal("accepted a conflicting overlap")
	}
	if err := b.put(4093, []byte("_abc")); err != nil {
		t.Fatal(err)
	}
	if n := b.read(read); n != 4 || string(read) != "abcd" {
		t.Fatal(n, string(read))
	}
	if n := b.read(read); n != 1 || read[0] != 'e' || b.read(read) != 0 {
		t.Fatal(n, string(read))
	}
}

func TestHysteria2HTTPSDownloadWhileReaderPaused(t *testing.T) {
	want := make([]byte, 16<<20)
	rand.Read(want)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/status" {
			io.WriteString(w, "connected")
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(want)))
		w.Write(want)
	}))
	t.Cleanup(origin.Close)
	in := Inbound{Type: "hysteria2", Tag: "server", Listen: "127.0.0.1", TLS: certificate(t), Users: []User{{Password: "test"}}}
	server := newTestRuntime(t, Config{Inbounds: []Inbound{in}, Outbounds: []Outbound{{Type: "direct", Tag: "direct"}}})
	out := testOutbound(t, in, server.Address("server"))
	out.Password = in.Users[0].Password
	runtime := newTestRuntime(t, Config{
		Inbounds:  []Inbound{{Type: "mixed", Tag: "browser", Listen: "127.0.0.1"}},
		Outbounds: []Outbound{out},
	})
	transport := origin.Client().Transport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: runtime.Address("browser")})
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 20 * time.Second}
	download, err := client.Get(origin.URL + "/file")
	if err != nil {
		t.Fatal(err)
	}
	defer download.Body.Close()
	var first [8192]byte
	if _, err := io.ReadFull(download.Body, first[:]); err != nil {
		t.Fatal(err)
	}
	status, err := client.Get(origin.URL + "/status")
	if err != nil {
		t.Fatal("parallel request while the download reader is paused:", err)
	}
	data, err := io.ReadAll(status.Body)
	status.Body.Close()
	if err != nil || string(data) != "connected" {
		t.Fatal(string(data), err)
	}
	hash := sha256.New()
	hash.Write(first[:])
	n, err := io.Copy(hash, download.Body)
	checksum := sha256.Sum256(want)
	if err != nil || n+int64(len(first)) != int64(len(want)) || !bytes.Equal(hash.Sum(nil), checksum[:]) {
		t.Fatalf("downloaded %d of %d bytes: %v", n+int64(len(first)), len(want), err)
	}
}
