package daemon

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func TestMeasureConnectionSpeedChecksBothTransferSizes(t *testing.T) {
	payload := make([]byte, speedTestBytes)
	for _, downloadSize := range []int{speedTestBytes, speedTestBytes - 1} {
		t.Run(strconv.Itoa(downloadSize), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Pokrov-Speed-Test", "v1")
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				read, err := io.Copy(io.Discard, r.Body)
				if r.Method != http.MethodPost || err != nil || read != speedTestBytes {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Length", strconv.Itoa(speedTestBytes))
				w.Write(payload[:downloadSize])
			}))
			defer server.Close()
			result, err := measureConnectionSpeed(context.Background(), server.Client(), server.URL)
			if downloadSize == speedTestBytes {
				if err != nil || result.LatencyMilliseconds <= 0 || result.UploadMbps <= 0 || result.DownloadMbps <= 0 {
					t.Fatalf("expected complete measurements, got %+v, %v", result, err)
				}
			} else if err == nil {
				t.Fatal("accepted a truncated download")
			}
		})
	}
}

type serviceTestTransport struct{}

func (serviceTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || req.URL.Path != "/" || req.Method != "GET" {
		return nil, io.ErrUnexpectedEOF
	}
	status := 200
	switch req.URL.Host {
	case "chatgpt.com":
		status = 403
	case "discord.com":
		return nil, io.ErrUnexpectedEOF
	}
	return &http.Response{StatusCode: status, Body: http.NoBody}, nil
}
func TestServiceCheckDistinguishesDenialFromNetworkFailure(t *testing.T) {
	result, err := checkServices(context.Background(), &http.Client{Transport: serviceTestTransport{}})
	statuses := result.(map[string]int)
	if err != nil || len(statuses) != 7 || statuses["youtube"] != 200 || statuses["chatgpt"] != 403 || statuses["discord"] != 0 {
		t.Fatal(result, err)
	}
}
