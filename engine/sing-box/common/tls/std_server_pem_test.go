package tls

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

func TestCombinedCertificateRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pair.pem")
	replace := func() {
		t.Helper()
		key, cert, err := GenerateCertificate(nil, nil, time.Now, "exit.test", time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(cert, key...), 0600); err != nil {
			t.Fatal(err)
		}
	}
	replace()
	server, err := NewSTDServer(context.Background(), log.NewNOPFactory().Logger(), option.InboundTLSOptions{
		Enabled: true, CertificatePath: path, KeyPath: path,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	listener, err := server.STDConfig()
	if err != nil {
		t.Fatal(err)
	}
	replace()
	if err := server.(*STDServerConfig).certificateUpdated(path); err != nil {
		t.Fatal(err)
	}
	current, err := listener.GetConfigForClient(nil)
	if err != nil || bytes.Equal(current.Certificates[0].Certificate[0], listener.Certificates[0].Certificate[0]) {
		t.Fatal("listener did not switch to the new pair")
	}
}
