// Adapted from the OpenFlux v0.17.1 Avito stripe (GPL-3.0-only).
package avito

import (
	"encoding/binary"
	"time"

	"github.com/p1neappleXpress/OpenFlux/transport"
)

func newStripe(c *carrier) *transport.StripedTransport {
	lane := &avitoLane{tx: &c.tx}
	c.rx.onData = func(blob []byte) {
		for len(blob) >= 4 {
			length := int(binary.BigEndian.Uint32(blob))
			if length <= 0 || length > len(blob)-4 {
				return
			}
			lane.receive(blob[4 : 4+length])
			blob = blob[4+length:]
		}
	}
	stripe := transport.NewStripedTransport([]transport.Transport{lane})
	stripe.SetOptions(transport.StripeOptions{
		PieceBytes: 32 << 10, DeadAfter: 5 * time.Second, NoDups: true,
		InitRTO: 3 * time.Second, MinRTO: 2 * time.Second, MaxRTO: 10 * time.Second,
	})
	stripe.Receive(c.CallReceive)
	return stripe
}

func (w *avitoWS) pullLoop(conn *avitoConn, source func(max int) [][]byte) error {
	var size [4]byte
	idle := time.NewTimer(time.Hour)
	defer idle.Stop()
	var blob []byte
	for {
		blob = blob[:0]
		for len(blob) < 256<<10 {
			pieces := source(1)
			if len(pieces) == 0 {
				break
			}
			for _, piece := range pieces {
				binary.BigEndian.PutUint32(size[:], uint32(len(piece)))
				blob = append(blob, size[:]...)
				blob = append(blob, piece...)
			}
		}
		if len(blob) == 0 {
			idle.Reset(50 * time.Millisecond)
			select {
			case <-w.ctx.Done():
				return errStopped
			case <-conn.done:
				return errStopped
			case <-w.wake:
			case <-idle.C:
			}
			idle.Stop()
			continue
		}
		if err := w.sendOp(conn, blob); err != nil {
			return err
		}
	}
}

type avitoLane struct {
	tx      *avitoWS
	receive func([]byte)
}

func (l *avitoLane) Start() error                  { return nil }
func (l *avitoLane) Stop() error                   { return nil }
func (l *avitoLane) Send(frame []byte) error       { return l.tx.Send(frame) }
func (l *avitoLane) Receive(callback func([]byte)) { l.receive = callback }
func (l *avitoLane) IsConnected() bool             { return l.tx.connected.Load() }
func (l *avitoLane) Stats() transport.TransportStats {
	return transport.TransportStats{Connected: l.IsConnected()}
}
func (l *avitoLane) SetFrameSource(source func(max int) [][]byte) { l.tx.pull.Store(&source) }
func (l *avitoLane) Wake() {
	select {
	case l.tx.wake <- struct{}{}:
	default:
	}
}
