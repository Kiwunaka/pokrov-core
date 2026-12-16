//go:build !with_quic

package main

import (
	"os"

	box "github.com/sagernet/sing-box"
)

func initializeHTTP3Client(instance *box.Box) error {
	return os.ErrInvalid
}
