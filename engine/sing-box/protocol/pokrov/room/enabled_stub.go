//go:build !with_olcrtc || !((android && arm64) || (windows && amd64))

package room

const RTCEnabled = false
