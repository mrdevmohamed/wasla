package grpc_server

import (
	"context"
	"net"
	"net/http"
	"time"
)

// Debug mirrors the old neko_common.Debug flag. Set from the -debug flag in RunCore.
var Debug bool

// VersionWasla is the app version stamp, e.g. "wasla-2.0.10-2026-12-06".
// Stamped by libs/build_go.sh with -X grpc_server.VersionWasla=...
var VersionWasla string = "N/A"

// Core glue: function variables wired by wasla_core (setupCore) so this
// package stays free of any sing-box import. The defaults below are the
// direct (no-proxy) implementations; wasla_core overrides them with
// box-backed versions once a core instance exists.

// GetCurrentInstance returns the running *box.Box as an opaque value (or nil).
var GetCurrentInstance func() interface{}

// DialContext dials network/addr through the given instance (or the current
// one when the argument is not a *box.Box); falls back to a direct dial.
var DialContext func(ctx context.Context, specifiedInstance interface{}, network, addr string) (net.Conn, error) = func(ctx context.Context, specifiedInstance interface{}, network, addr string) (net.Conn, error) {
	return DialContextSystem(ctx, network, addr)
}

// DialUDP returns a UDP packet connection through the given instance.
var DialUDP func(ctx context.Context, specifiedInstance interface{}) (net.PacketConn, error) = DialUDPSystem

// CreateProxyHttpClient returns an *http.Client whose transport dials through
// the given instance (or directly when there is no instance).
var CreateProxyHttpClient func(specifiedInstance interface{}) *http.Client = func(specifiedInstance interface{}) *http.Client {
	return CreateProxyHttpClientSystem()
}

// NetDialer is the direct dialer used when no core instance is available.
var NetDialer = &net.Dialer{}

// DialContextSystem dials directly, without any proxy.
func DialContextSystem(ctx context.Context, network, addr string) (net.Conn, error) {
	return NetDialer.DialContext(ctx, network, addr)
}

// DialUDPSystem returns a direct UDP socket.
func DialUDPSystem(ctx context.Context, specifiedInstance interface{}) (net.PacketConn, error) {
	return net.ListenUDP("udp", &net.UDPAddr{})
}

// CreateProxyHttpClientSystem returns a plain direct HTTP client.
func CreateProxyHttpClientSystem() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			TLSHandshakeTimeout:   time.Second * 3,
			ResponseHeaderTimeout: time.Second * 3,
		},
	}
}
