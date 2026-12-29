package uplink

import (
	"encoding/binary"
	"errors"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const ipUnicastIF = 31 // IP_UNICAST_IF

// markSocket ties a socket to the physical network card. Sockets to this
// computer itself (tests, local proxies) are left alone.
func markSocket(network, addr string, c syscall.RawConn) error {
	index, set := Physical()
	if !set || strings.HasPrefix(addr, "127.") {
		return nil
	}
	if index == 0 {
		return errors.New("no network connection")
	}
	// IPv4 wants the index in network byte order.
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], index)
	v := *(*int32)(unsafe.Pointer(&b[0]))
	var serr error
	if err := c.Control(func(fd uintptr) {
		serr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIF, int(v))
	}); err != nil {
		return err
	}
	return serr
}
