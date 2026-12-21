package hcore

import (
	"context"
	"sync"
	"time"

	hcommon "github.com/Kiwunaka/POKROV-core/v2/hcommon"
	C "github.com/sagernet/sing-box/constant"
)

func (s *CoreService) Close(ctx context.Context, closeReq *CloseRequest) (*hcommon.Empty, error) {
	if closeReq == nil {
		return nil, nil
	}
	mode := closeReq.Mode
	if grpcServer[mode] == nil {
		Log(LogLevel_WARNING, LogType_CORE, "grpcServer already stoped")
		return nil, nil
	}

	CloseGrpcServer(mode)
	return &hcommon.Empty{}, nil
}

var devicePauseMu sync.Mutex

func Pause() {
	devicePauseMu.Lock()
	defer devicePauseMu.Unlock()
	if box := static.Instance(); box != nil {
		if manager := box.PauseManager(); manager != nil {
			if core := box.Box(); core != nil {
				core.CloseIdleConnections()
			}
			manager.DevicePause()
			if C.IsIos {
				if static.endPauseTimer == nil {
					static.endPauseTimer = time.AfterFunc(time.Minute, manager.DeviceWake)
				} else {
					static.endPauseTimer.Reset(time.Minute)
				}
			}
		}
	}
}

func Wake() {
	devicePauseMu.Lock()
	defer devicePauseMu.Unlock()
	if box := static.Instance(); box != nil {
		if manager := box.PauseManager(); manager != nil {
			// if !C.IsIos {
			manager.DeviceWake()
			// }
		}
	}

}
