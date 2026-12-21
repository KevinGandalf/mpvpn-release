//go:build !linux

package fremd

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
)

// Client uplinks need Linux network namespaces.

var errUnsupported = errors.New("client uplinks need Linux")

const FlowMark = 0x6d7066
const IfacePrefix = "mpfc"

var Subnet = netip.MustParsePrefix("10.231.0.0/16")

type Namespace struct {
	Name, Host, Peer   string
	HostAddr, PeerAddr netip.Addr
}

func (n *Namespace) Dial(context.Context, string, string, string) (net.Conn, error) {
	return nil, errUnsupported
}
func (n *Namespace) ListenUDP(context.Context) (net.PacketConn, error) { return nil, errUnsupported }

type Instance struct{}

type Status struct {
	KeyExchange string `json:"key_exchange,omitempty"`
	PQ          bool   `json:"pq,omitempty"`
}

type LoginState struct {
	State, URL, Error string
}

func (i *Instance) StartLogin() (LoginState, error) { return LoginState{}, errUnsupported }
func (i *Instance) Login() LoginState               { return LoginState{} }

func Start(string, *Config, []netip.Addr, func(*Namespace)) (*Instance, error) {
	return nil, errUnsupported
}
func (i *Instance) Namespace() *Namespace { return nil }
func (i *Instance) Plan() Plan            { return Plan{} }
func (i *Instance) Ready() error          { return errUnsupported }
func (i *Instance) Status() Status        { return Status{} }
func (i *Instance) Dial(context.Context, string, string) (net.Conn, error) {
	return nil, errUnsupported
}
func (i *Instance) Close() error { return nil }

func RunCLI(string, []string, io.Reader, io.Writer, io.Writer) error { return errUnsupported }
func MaybeWrap()                                                     {}
