// Adapted from OpenFlux v0.17.1's Avito transport (GPL-3.0-only).
package avito

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

const (
	baseURL        = "https://code.avito.ru"
	avitoWebsocket = "wss://code.avito.ru"
	avitoUA        = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:155.0) Gecko/20100101 Firefox/155.0"
	shareDBType    = "http://sharejs.org/types/textv1"
)

var (
	errRefused   = errors.New("Avito room refused the subscription")
	errRoomLimit = errors.New("Avito room operation limit reached")
	errStopped   = errors.New("Avito transport stopped")
)

type avitoWS struct {
	roomID   string
	ctx      context.Context
	dial     dialContext
	stopPair context.CancelCauseFunc

	conn    *websocket.Conn
	writeMu sync.Mutex
	connID  string
	ver     int
	docLen  int
	seq     int

	// needJoin is set when Avito says the room was never joined (see registerRoom).
	needJoin bool

	connected atomic.Bool
	onData    func([]byte)
	sendQueue chan []byte
	pull      atomic.Pointer[func(max int) [][]byte]
	wake      chan struct{}
}

func (w *avitoWS) openSocket() (*websocket.Conn, error) {
	wsURL := avitoWebsocket + "/sharedb"

	header := http.Header{}
	header.Set("User-Agent", avitoUA)
	header.Set("Origin", baseURL)

	dialer := websocket.Dialer{
		NetDialContext:   w.dial,
		HandshakeTimeout: 15 * time.Second,
		ReadBufferSize:   256 << 10,
		WriteBufferSize:  256 << 10,
	}
	if !processGate.wait(w.ctx) {
		return nil, errStopped
	}
	conn, resp, err := dialer.DialContext(w.ctx, wsURL, header)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			return nil, errRefused
		}
		// Avito answers a handshake it has too many of from one address with 429; every room backs
		// off together, and for longer each time, or the retries keep the limit up for good.
		if resp != nil && (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable) {
			processGate.limited(parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()))
			return nil, errors.New("Avito room is rate limited")
		}
		return nil, fmt.Errorf("dial: %w", err)
	}
	return conn, nil
}

func (w *avitoWS) writeJSON(v interface{}) error {
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	if w.conn == nil {
		return fmt.Errorf("ws not connected")
	}
	w.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := w.conn.WriteMessage(websocket.TextMessage, data); err != nil {
		w.conn.Close()
		return err
	}
	return nil
}

func (w *avitoWS) readJSON(v interface{}) error {
	w.conn.SetReadDeadline(time.Now().Add(90 * time.Second))
	_, raw, err := w.conn.ReadMessage()
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

func (w *avitoWS) subscribe() error {
	var init struct {
		ID string `json:"id"`
	}
	if err := w.readJSON(&init); err != nil {
		return fmt.Errorf("init: %w", err)
	}
	w.connID = init.ID

	if err := w.writeJSON(map[string]interface{}{
		"a": "s", "c": "docs", "d": w.roomID, "v": nil,
	}); err != nil {
		return fmt.Errorf("subscribe: %w", err)
	}

	var sub map[string]interface{}
	if err := w.readJSON(&sub); err != nil {
		return fmt.Errorf("subscribe reply: %w", err)
	}

	if rejection := sub["error"]; rejection != nil {
		return w.rejected(rejection, errRefused)
	}

	doc, _ := sub["data"].(map[string]interface{})
	if doc == nil {
		doc = sub
	}
	if v, ok := doc["v"].(float64); ok {
		w.ver = int(v)
	}
	data, _ := doc["data"].(string)
	w.docLen = len(data)
	w.seq = 1

	if doc["type"] == nil {
		if err := w.writeJSON(map[string]interface{}{
			"a": "op", "c": "docs", "d": w.roomID, "v": 0,
			"src": w.connID, "seq": w.seq,
			"create": map[string]interface{}{"type": shareDBType, "data": ""},
		}); err != nil {
			return fmt.Errorf("create doc: %w", err)
		}
		var reply map[string]interface{}
		if err := w.readJSON(&reply); err != nil {
			return fmt.Errorf("create reply: %w", err)
		}
		if errMsg := reply["error"]; errMsg != nil {
			if isRoomNotFound(errMsg) {
				w.needJoin = true // the room was never joined: run() does that, then connects again
			}
			return w.rejected(errMsg, errors.New("Avito document unavailable"))
		}
		w.ver = 1
		w.docLen = 0
		w.seq = 2
	}

	return nil
}

// A terminal refusal applies to both directions of this pair. Do not retry
// either room or delay a different provider while waiting for the dial timer.
func (w *avitoWS) rejected(reply any, fallback error) error {
	if strings.Contains(fmt.Sprint(reply), "ERR_ROOM_OPERATION_LIMIT") {
		w.stopPair(errRoomLimit)
		return errRoomLimit
	}
	return fallback
}

func (w *avitoWS) run() {
	delay := 100 * time.Millisecond
	for w.ctx.Err() == nil {
		up := time.Now()
		err := w.connectAndServe()
		w.connected.Store(false)
		if errors.Is(err, errRefused) {
			w.stopPair(errRefused)
			return
		}
		if w.ctx.Err() != nil {
			return
		}
		if time.Since(up) > 30*time.Second {
			delay = 100 * time.Millisecond
		}
		if w.needJoin {
			w.needJoin = false
			if err := registerRoom(w.ctx, w.roomID, w.dial); err == nil {
				delay = 100 * time.Millisecond
				continue
			} else if errors.Is(err, errRefused) {
				w.stopPair(errRefused)
				return
			}
		}
		if !sleepCtx(w.ctx, delay) {
			return
		}
		delay = min(time.Duration(float64(delay)*1.3), 10*time.Second)
	}
}

func (w *avitoWS) connectAndServe() error {
	conn, err := w.openSocket()
	if err != nil {
		return err
	}
	unhook := context.AfterFunc(w.ctx, func() { conn.Close() })
	defer unhook()
	w.writeMu.Lock()
	w.conn = conn
	w.writeMu.Unlock()
	defer func() {
		w.writeMu.Lock()
		w.conn = nil
		w.writeMu.Unlock()
		conn.Close()
	}()

	conn.SetReadLimit(8 << 20)

	if err := w.subscribe(); err != nil {
		return err
	}
	w.connected.Store(true)

	// Single reader dispatches acks to sendLoop and peer ops to onData. Both
	// loops belong to this socket: done ends them with it, and the send loop
	// is waited for, so a loop from a dead socket never takes the next one's
	// acks or writes into it with a stale version.
	c := &avitoConn{done: make(chan struct{}), ack: make(chan map[string]interface{}, 64)}
	readDone := make(chan error, 1)
	go func() {
		readDone <- w.readLoop(conn, c)
	}()

	sendDone := make(chan error, 1)
	go func() {
		sendDone <- w.sendLoop(c)
	}()

	readEnded, sendEnded := false, false
	select {
	case err = <-readDone:
		readEnded = true
	case err = <-sendDone:
		sendEnded = true
	case <-w.ctx.Done():
		err = errStopped
	}
	close(c.done)
	w.connected.Store(false)
	conn.Close()
	if !sendEnded {
		<-sendDone
	}
	// The reader too: the deferred w.conn = nil must not land under it, and
	// it must never go on to read the next socket. conn.Close above makes
	// its ReadMessage fail at once.
	if !readEnded {
		<-readDone
	}
	return err
}

// avitoConn is one socket's lifetime: done closes when it ends, ack carries
// the server's replies to the send loop.
type avitoConn struct {
	done chan struct{}
	ack  chan map[string]interface{}
}

// readLoop is the sole reader on the WebSocket. It routes ack replies to
// the sendLoop's ackCh and delivers peer ops to onData. It reads its own
// socket, not w.conn, which the next connection replaces (or nils).
func (w *avitoWS) readLoop(conn *websocket.Conn, c *avitoConn) error {
	for {
		conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		_, raw, err := conn.ReadMessage()
		if err != nil {
			return err
		}
		var msg map[string]interface{}
		if json.Unmarshal(raw, &msg) != nil {
			continue
		}

		a, _ := msg["a"].(string)
		src, _ := msg["src"].(string)

		switch {
		case a == "op" && src != "" && src != w.connID:
			if w.onData != nil {
				w.handlePeerOp(msg)
			}
		default:
			if w.onData != nil {
				continue
			}
			// Ack for our op, or any other server reply.
			select {
			case c.ack <- msg:
			case <-c.done:
				return errStopped
			case <-w.ctx.Done():
				return errStopped
			}
		}
	}
}

func (w *avitoWS) handlePeerOp(msg map[string]interface{}) {
	ops, ok := msg["op"].([]interface{})
	if !ok || len(ops) == 0 {
		return
	}
	for _, op := range ops {
		s, ok := op.(string)
		if !ok || len(s) == 0 {
			continue
		}
		decoded, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			continue
		}
		if w.onData != nil {
			w.onData(decoded)
		}
	}
}

func (w *avitoWS) sendLoop(c *avitoConn) error {
	if source := w.pull.Load(); source != nil {
		return w.pullLoop(c, *source)
	}
	for {
		select {
		case <-w.ctx.Done():
			return errStopped
		case <-c.done:
			return errStopped
		case data := <-w.sendQueue:
			if err := w.sendOp(c, data); err != nil {
				return err
			}
		}
	}
}

func (w *avitoWS) sendOp(c *avitoConn, data []byte) error {
	encoded := base64.StdEncoding.EncodeToString(data)

	var op []interface{}
	if w.docLen > 0 {
		op = []interface{}{map[string]int{"d": w.docLen}, encoded}
	} else {
		op = []interface{}{encoded}
	}

	if err := w.writeJSON(map[string]interface{}{
		"a": "op", "c": "docs", "d": w.roomID,
		"v": w.ver, "src": w.connID, "seq": w.seq, "op": op,
	}); err != nil {
		return err
	}

	// Wait for the ack from readLoop.
	select {
	case reply := <-c.ack:
		if errMsg := reply["error"]; errMsg != nil {
			return w.rejected(errMsg, errors.New("Avito document update refused"))
		}
		if v, ok := reply["v"].(float64); ok {
			w.ver = int(v) + 1
		} else {
			w.ver++
		}
	case <-c.done:
		return errStopped
	case <-w.ctx.Done():
		return errStopped
	}

	w.seq++
	w.docLen = len(encoded)
	return nil
}

func (w *avitoWS) Send(data []byte) error {
	select {
	case w.sendQueue <- append([]byte(nil), data...):
		return nil
	case <-w.ctx.Done():
		return errStopped
	}
}

// joinName is the participant name the carrier joins a room under (letters, digits, spaces and hyphens are allowed).
const joinName = "OpenFlux"

// registerRoom does what Avito's web client does when it opens a room: it joins it over Socket.IO
// (`42["join",{"name","roomId"}]`, answered by `initialize`). A room made by the REST call alone is unknown to the
// realtime side ("room is not found in MongoDB" when its document is created); once it has been joined, once, the
// document can be created and used over ShareDB, also by those who join later and with the Socket.IO connection closed.
// The handshake counts against Avito's rate limit like any other, so it goes through the gate.
func registerRoom(ctx context.Context, roomID string, dial dialContext) error {
	if !processGate.wait(ctx) {
		return errStopped
	}
	wsURL := avitoWebsocket + "/socket.io/?EIO=4&transport=websocket"
	header := http.Header{}
	header.Set("User-Agent", avitoUA)
	header.Set("Origin", baseURL)
	dialer := websocket.Dialer{
		NetDialContext:    dial,
		HandshakeTimeout:  15 * time.Second,
		EnableCompression: true,
	}
	conn, resp, err := dialer.DialContext(ctx, wsURL, header)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			return errRefused
		}
		if resp != nil && (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable) {
			processGate.limited(parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()))
			return fmt.Errorf("join: HTTP %d (too many connections from this address): %w", resp.StatusCode, err)
		}
		return fmt.Errorf("join: %w", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	conn.SetReadLimit(8 << 20)

	// read waits for a frame starting with prefix, answering Engine.IO pings on the way.
	read := func(prefix string) (string, error) {
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			_ = conn.SetReadDeadline(deadline)
			_, raw, err := conn.ReadMessage()
			if err != nil {
				return "", err
			}
			s := string(raw)
			if s == "2" {
				_ = conn.SetWriteDeadline(deadline)
				_ = conn.WriteMessage(websocket.TextMessage, []byte("3"))
				continue
			}
			if strings.HasPrefix(s, prefix) {
				return s, nil
			}
			if strings.HasPrefix(s, `42["join-error"`) {
				return "", errors.New("Avito room join refused")
			}
		}
		return "", fmt.Errorf("no %q from Avito in 10 s", prefix)
	}
	if _, err := read("0{"); err != nil {
		return fmt.Errorf("join: engine.io open: %w", err)
	}
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := conn.WriteMessage(websocket.TextMessage, []byte("40")); err != nil {
		return fmt.Errorf("join: %w", err)
	}
	if _, err := read("40"); err != nil {
		return fmt.Errorf("join: socket.io connect: %w", err)
	}
	payload, _ := json.Marshal([]interface{}{"join", map[string]string{"name": joinName, "roomId": roomID}})
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := conn.WriteMessage(websocket.TextMessage, append([]byte("42"), payload...)); err != nil {
		return fmt.Errorf("join: %w", err)
	}
	if _, err := read(`42["initialize"`); err != nil {
		return fmt.Errorf("join: %w", err)
	}
	return nil
}

// isRoomNotFound reports whether a ShareDB error is Avito's "this room was never joined".
func isRoomNotFound(errMsg interface{}) bool {
	m, ok := errMsg.(map[string]interface{})
	if !ok {
		return false
	}
	code, _ := m["code"].(string)
	return code == "ERR_ROOM_NOT_FOUND"
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}
