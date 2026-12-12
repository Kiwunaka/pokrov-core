package avito

import (
	"context"
	"errors"
	"testing"
)

func TestRoomLimitStopsOnlyTheAffectedPair(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	c := newCarrier(ctx, cancel, []string{"rx", "tx"}, nil)
	defer c.cancel()
	if err := c.tx.rejected(map[string]any{"code": "ERR_ROOM_NOT_FOUND"}, errStopped); err != errStopped || ctx.Err() != nil {
		t.Fatal("ordinary join recovery was disabled")
	}
	err := c.tx.rejected(map[string]any{"code": "ERR_ROOM_OPERATION_LIMIT"}, errStopped)
	if !errors.Is(err, errRoomLimit) || !errors.Is(context.Cause(c.rx.ctx), errRoomLimit) {
		t.Fatal("room limit did not cancel its receiving peer")
	}
	if _, _, err := (&Outbound{ctx: ctx}).session(); !errors.Is(err, errRoomLimit) {
		t.Fatal("a new dial should return the refusal without going online")
	}
}
