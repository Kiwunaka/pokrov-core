// pokrov-node-probe consumes one private native profile on stdin and exits
// after Core has closed the isolated candidate. It never writes a profile.
package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/Kiwunaka/POKROV-core/v2/hcore"
	"github.com/sagernet/sing-box/experimental/libbox"
)

func main() {
	// Only the trusted launcher can enable the companion bundled with this probe.
	if len(os.Args) > 1 {
		if len(os.Args) != 2 || os.Args[1] != "--slipstream" {
			os.Exit(2)
		}
		exe, err := os.Executable()
		if err != nil {
			os.Exit(2)
		}
		dir := filepath.Dir(exe)
		client := filepath.Join(dir, "slipstream-client")
		if runtime.GOOS == "windows" {
			client += ".exe"
		}
		// Initialize the process identity and keep temporary certificates in the private bundle.
		if libbox.Setup(&libbox.SetupOptions{
			BasePath: dir, WorkingPath: dir, TempPath: dir, SlipstreamClientPath: client,
		}) != nil {
			fmt.Fprintln(os.Stderr, "setup:slipstream_unavailable")
			os.Exit(2)
		}
	}
	const maxProfile = 2 << 20
	profile, err := io.ReadAll(io.LimitReader(os.Stdin, maxProfile+1))
	if err != nil || len(profile) == 0 || len(profile) > maxProfile {
		os.Exit(2)
	}
	result := hcore.ProbeCandidate(string(profile), "node-admission", 25*time.Second, "", nil, nil)
	if !result.Success || result.HTTP64KFailure != "" {
		fmt.Fprintf(os.Stderr, "%s:%s\n", result.Stage, result.FailureKind)
		os.Exit(1)
	}
	fmt.Println("owned_204_and_64k")
}
