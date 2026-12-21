package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
)

const speedTestEndpoint = "https://api.pokrov.space/api/public/vpn-speed"
const speedTestBytes = 2_000_000

type speedTestResult struct {
	LatencyMilliseconds float64 `json:"latency_ms"`
	DownloadMbps        float64 `json:"download_mbps"`
	UploadMbps          float64 `json:"upload_mbps"`
}

// ConnectionSpeedTest measures the selected leaf of the current full-tunnel
// profile. Keeping a reference to the leaf avoids redialling through a new
// selector result in the middle of the test.
func (s *StartedService) ConnectionSpeedTest(interrupted func() bool) (string, error) {
	return s.runRouteCheck(interrupted, 55*time.Second, func(ctx context.Context, client *http.Client) (any, error) {
		return measureConnectionSpeed(ctx, client, speedTestEndpoint)
	})
}

// CheckServices is explicitly requested by the host. A successful response
// describes HTTPS reachability only, never login or region eligibility.
func (s *StartedService) CheckServices(interrupted func() bool) (string, error) {
	return s.runRouteCheck(interrupted, 20*time.Second, checkServices)
}

func checkServices(ctx context.Context, client *http.Client) (any, error) {
	services := map[string]string{
		"youtube": "www.youtube.com", "telegram": "web.telegram.org", "instagram": "www.instagram.com",
		"chatgpt": "chatgpt.com", "gemini": "gemini.google.com", "discord": "discord.com", "tiktok": "www.tiktok.com",
	}
	result := make(map[string]int, len(services))
	var mu sync.Mutex
	var workers sync.WaitGroup
	slots := make(chan struct{}, 3)
	for name, host := range services {
		workers.Go(func() {
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-ctx.Done():
				return
			}
			attempt, cancel := context.WithTimeout(ctx, 6*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(attempt, http.MethodGet, "https://"+host+"/", nil)
			resp, err := client.Do(req)
			status := 0
			if err == nil {
				status = resp.StatusCode
				resp.Body.Close()
			}
			mu.Lock()
			result[name] = status
			mu.Unlock()
		})
	}
	workers.Wait()
	return result, ctx.Err()
}

func (s *StartedService) runRouteCheck(interrupted func() bool, timeout time.Duration, check func(context.Context, *http.Client) (any, error)) (string, error) {
	if !s.serviceAccess.TryRLock() {
		return "", errors.New("speed_test_unavailable")
	}
	instance := s.instance
	running := s.serviceStatus.Status == ServiceStatus_STARTED
	s.serviceAccess.RUnlock()
	if !running || instance == nil {
		return "", errors.New("speed_test_unavailable")
	}
	outbounds := instance.instance.Outbound()
	defaultOutbound := outbounds.Default()
	if defaultOutbound == nil {
		return "", errors.New("speed_test_unavailable")
	}
	tag := defaultOutbound.Tag()
	leaf, ok := selectedProbeLeaf(tag, outbounds.Outbound)
	if !ok || leaf.Type() == C.TypeDirect || leaf.Type() == C.TypeBlock {
		return "", errors.New("speed_test_unavailable")
	}

	ctx, cancel := context.WithTimeout(instance.ctx, timeout)
	defer cancel()
	if interrupted != nil {
		if interrupted() {
			return "", context.Canceled
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			ticker := time.NewTicker(80 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if interrupted() {
						cancel()
						return
					}
				}
			}
		}()
		defer func() {
			cancel()
			<-done
		}()
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := leaf.DialContext(ctx, network, M.ParseSocksaddr(address))
			if err != nil {
				return nil, err
			}
			return instance.TrafficManager().TrackSpeedTest(conn, leaf.Type()), nil
		},
		DisableCompression: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	result, err := check(ctx, client)
	if err != nil {
		return "", err
	}
	if !s.serviceAccess.TryRLock() {
		return "", errors.New("speed_test_route_changed")
	}
	sameInstance := s.instance == instance && s.serviceStatus.Status == ServiceStatus_STARTED
	s.serviceAccess.RUnlock()
	currentLeaf, _ := selectedProbeLeaf(tag, outbounds.Outbound)
	if !sameInstance || currentLeaf != leaf || ctx.Err() != nil {
		return "", errors.New("speed_test_route_changed")
	}
	encoded, err := json.Marshal(result)
	return string(encoded), err
}

func measureConnectionSpeed(ctx context.Context, client *http.Client, endpoint string) (speedTestResult, error) {
	var result speedTestResult
	start := time.Now()
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, endpoint, nil)
	if err != nil {
		return result, err
	}
	response, err := client.Do(request)
	if err != nil {
		return result, err
	}
	result.LatencyMilliseconds = float64(time.Since(start)) / float64(time.Millisecond)
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent || response.Header.Get("X-Pokrov-Speed-Test") != "v1" {
		return result, errors.New("speed_test_endpoint_unavailable")
	}

	request, err = http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(make([]byte, speedTestBytes)))
	if err != nil {
		return result, err
	}
	request.Header.Set("Content-Type", "application/octet-stream")
	start = time.Now()
	response, err = client.Do(request)
	if err != nil {
		return result, err
	}
	defer response.Body.Close()
	result.UploadMbps = float64(speedTestBytes*8) / time.Since(start).Seconds() / 1e6
	if response.StatusCode != http.StatusOK || response.Header.Get("X-Pokrov-Speed-Test") != "v1" ||
		response.ContentLength != speedTestBytes || response.Header.Get("Content-Encoding") != "" {
		return result, errors.New("speed_test_invalid_response")
	}
	start = time.Now()
	read, err := io.Copy(io.Discard, io.LimitReader(response.Body, speedTestBytes))
	if err != nil {
		return result, err
	}
	if read != speedTestBytes {
		return result, io.ErrUnexpectedEOF
	}
	result.DownloadMbps = float64(read*8) / time.Since(start).Seconds() / 1e6
	return result, nil
}
