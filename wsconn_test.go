package remotedialer

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

type fakeWSConn struct {
	writeMessageCallback func(int, time.Time, []byte) error
}

func (f fakeWSConn) Close() error {
	return nil
}

func (f fakeWSConn) NextReader() (int, io.Reader, error) {
	return 0, nil, errors.New("not implemented")
}

func (f fakeWSConn) WriteMessage(messageType int, deadline time.Time, data []byte) error {
	if cb := f.writeMessageCallback; cb != nil {
		return cb(messageType, deadline, data)
	}
	return errors.New("callback not provided")
}

func (f fakeWSConn) WriteControl(int, time.Time, []byte) error {
	return errors.New("not implemented")
}

func websocketPair(t *testing.T) (*websocket.Conn, *websocket.Conn) {
	t.Helper()
	connections := make(chan *websocket.Conn, 1)
	errors := make(chan error, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var upgrader websocket.Upgrader
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			errors <- err
			return
		}
		connections <- conn
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	dialer := websocket.Dialer{
		TLSClientConfig:  &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		HandshakeTimeout: 5 * time.Second,
	}
	peer, response, err := dialer.Dial("wss"+strings.TrimPrefix(server.URL, "https"), nil)
	if response != nil && response.Body != nil {
		if err := response.Body.Close(); err != nil {
			t.Errorf("close handshake response: %v", err)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeTestWebsocket(t, peer) })
	select {
	case conn := <-connections:
		t.Cleanup(func() { closeTestWebsocket(t, conn) })
		return conn, peer
	case err := <-errors:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out accepting WebSocket")
	}
	return nil, nil
}

func closeTestWebsocket(t *testing.T, conn *websocket.Conn) {
	t.Helper()
	if err := conn.Close(); err != nil {
		t.Logf("close test WebSocket: %v", err)
	}
}

func TestWSConnConcurrentControlAndMessageWrites(t *testing.T) {
	for _, messageType := range []int{websocket.PingMessage, websocket.PongMessage} {
		name := "ping"
		if messageType == websocket.PongMessage {
			name = "pong"
		}
		t.Run(name, func(t *testing.T) { testConcurrentControlAndMessageWrites(t, messageType) })
	}
}

func awaitTestResult(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for WebSocket operation")
		return nil
	}
}

func TestWSConnWriteTimeoutWhileLocked(t *testing.T) {
	conn, peer := websocketPair(t)
	wrapper := newWSConn(conn)
	boundTestWebsockets(t, conn, peer)
	wrapper.Lock()
	locked := true
	t.Cleanup(func() {
		if locked {
			wrapper.Unlock()
		}
	})
	result := make(chan error, 1)
	go func() {
		result <- wrapper.WriteMessage(websocket.BinaryMessage, time.Now().Add(20*time.Millisecond), []byte("payload"))
	}()
	if err := awaitTestResult(t, result); err == nil || err.Error() != "i/o timeout" {
		t.Fatalf("write error = %v, want i/o timeout", err)
	}
	wrapper.Unlock()
	locked = false
	// Timeout bounds the caller, not cancellation of the queued write goroutine.
	messageType, data, err := peer.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	if messageType != websocket.BinaryMessage || string(data) != "payload" {
		t.Fatalf("unexpected queued write: type=%d data=%q", messageType, data)
	}
	// The queued writer must release the mutex before a deadline refresh completes.
	go func() { result <- wrapper.refreshWriteDeadline() }()
	if err := awaitTestResult(t, result); err != nil {
		t.Fatal(err)
	}
}

func TestWSConnCloseInterruptsRead(t *testing.T) {
	conn, peer := websocketPair(t)
	wrapper := newWSConn(conn)
	boundTestWebsockets(t, conn, peer)
	result := make(chan error, 1)
	started := make(chan struct{})
	go func() {
		close(started)
		_, _, err := wrapper.NextReader()
		result <- err
	}()
	<-started
	if err := wrapper.Close(); err != nil {
		t.Fatal(err)
	}
	if err := awaitTestResult(t, result); err == nil {
		t.Fatal("read succeeded after Close")
	}
}

func TestWSConnCloseWhileWriteLocked(t *testing.T) {
	conn, peer := websocketPair(t)
	wrapper := newWSConn(conn)
	boundTestWebsockets(t, conn, peer)
	wrapper.Lock()
	closed := make(chan error, 1)
	go func() { closed <- wrapper.Close() }()
	// Close must not wait for the write mutex.
	err := func() error {
		defer wrapper.Unlock()
		return awaitTestResult(t, closed)
	}()
	if err != nil {
		t.Fatal(err)
	}
	for _, deadline := range []time.Time{{}, time.Now().Add(time.Second)} {
		if err := wrapper.WriteMessage(websocket.BinaryMessage, deadline, []byte("payload")); err == nil {
			t.Fatal("message write succeeded after Close")
		}
	}
	if err := wrapper.WriteControl(websocket.PingMessage, time.Now().Add(time.Second), nil); err == nil {
		t.Fatal("control write succeeded after Close")
	}
}

func TestWSConnControlHandlersAfterClose(t *testing.T) {
	for _, name := range []string{"ping", "pong"} {
		t.Run(name, func(t *testing.T) {
			conn, peer := websocketPair(t)
			wrapper := newWSConn(conn)
			boundTestWebsockets(t, conn, peer)
			if err := wrapper.Close(); err != nil {
				t.Fatal(err)
			}
			handler := conn.PingHandler()
			if name == "pong" {
				handler = conn.PongHandler()
			}
			result := make(chan error, 1)
			go func() { result <- handler("control") }()
			if err := awaitTestResult(t, result); err == nil {
				t.Fatal("control handler succeeded after Close")
			}
		})
	}
}

func testConcurrentControlAndMessageWrites(t *testing.T, messageType int) {
	t.Helper()
	conn, peer := websocketPair(t)
	wrapper := newWSConn(conn)
	const count = 256
	controls, pongs := countTestControls(conn, messageType), 0
	peer.SetPongHandler(func(string) error { pongs++; return nil })
	boundTestWebsockets(t, conn, peer)
	results := make(chan error, 3)
	peerResult := make(chan error, 1)
	var workers sync.WaitGroup
	workers.Add(4)
	t.Cleanup(func() {
		closeTestWebsocket(t, conn)
		closeTestWebsocket(t, peer)
		workers.Wait()
	})
	go func() { defer workers.Done(); results <- writeTestMessages(wrapper, count) }()
	go func() {
		defer workers.Done()
		results <- readTestControlCompletion(conn)
	}()
	go func() { defer workers.Done(); results <- sendTestControls(peer, messageType, count) }()
	go func() { defer workers.Done(); peerResult <- readTestMessages(peer, count) }()
	for range 3 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if *controls != count {
		t.Fatalf("handled %d controls, want %d", *controls, count)
	}
	if err := wrapper.WriteMessage(websocket.TextMessage, time.Time{}, []byte("done")); err != nil {
		t.Fatal(err)
	}
	if err := <-peerResult; err != nil {
		t.Fatal(err)
	}
	if messageType == websocket.PingMessage && pongs != count {
		t.Fatalf("received %d pong replies, want %d", pongs, count)
	}
}

func boundTestWebsockets(t *testing.T, conn, peer *websocket.Conn) {
	t.Helper()
	// Bound all goroutines even when a handler refreshes the read deadline.
	timer := time.AfterFunc(10*time.Second, func() {
		closeTestWebsocket(t, conn)
		closeTestWebsocket(t, peer)
	})
	t.Cleanup(func() { timer.Stop() })
}

func readTestControlCompletion(conn *websocket.Conn) error {
	messageType, data, err := conn.ReadMessage()
	if err != nil {
		return err
	}
	if messageType != websocket.TextMessage || string(data) != "controls done" {
		return errors.New("unexpected control completion message")
	}
	return nil
}

func countTestControls(conn *websocket.Conn, messageType int) *int {
	count := new(int)
	if messageType == websocket.PingMessage {
		handler := conn.PingHandler()
		conn.SetPingHandler(func(data string) error { (*count)++; return handler(data) })
	} else {
		handler := conn.PongHandler()
		conn.SetPongHandler(func(data string) error { (*count)++; return handler(data) })
	}
	return count
}

func writeTestMessages(conn *wsWrapper, count int) error {
	for i := range count {
		deadline := time.Time{}
		if i%2 == 0 {
			deadline = time.Now().Add(5 * time.Second)
		}
		if err := conn.WriteMessage(websocket.BinaryMessage, deadline, []byte("payload")); err != nil {
			return err
		}
	}
	return nil
}

func sendTestControls(peer *websocket.Conn, messageType, count int) error {
	for range count {
		if err := peer.WriteControl(messageType, nil, time.Now().Add(5*time.Second)); err != nil {
			return err
		}
	}
	return peer.WriteMessage(websocket.TextMessage, []byte("controls done"))
}

func readTestMessages(peer *websocket.Conn, count int) error {
	for range count {
		messageType, data, err := peer.ReadMessage()
		if err != nil {
			return err
		}
		if messageType != websocket.BinaryMessage || !bytes.Equal(data, []byte("payload")) {
			return errors.New("unexpected message type or payload")
		}
	}
	messageType, data, err := peer.ReadMessage()
	if err != nil {
		return err
	}
	if messageType != websocket.TextMessage || string(data) != "done" {
		return errors.New("unexpected completion message")
	}
	return nil
}
