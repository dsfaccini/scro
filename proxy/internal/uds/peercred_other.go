//go:build !linux && !darwin

package uds

import (
	"errors"
	"net"
)

// VerifyPeerEUID fails closed on platforms without SO_PEERCRED / LOCAL_PEERCRED.
func VerifyPeerEUID(net.Conn) error {
	return errors.New("unix socket peer credential verification is unsupported on this platform")
}
