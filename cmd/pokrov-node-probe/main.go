// pokrov-node-probe consumes one private native profile on stdin and exits
// after Core has closed the isolated candidate. It never writes a profile.
package main

import (
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Kiwunaka/POKROV-core/v2/hcore"
)

func main() {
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
