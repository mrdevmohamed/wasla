package warpx

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	utls "github.com/metacubex/utls"
	"golang.org/x/crypto/curve25519"
)

// Registration guidance shown on failure. Registration is the one place
// where a generic error would actively mislead: a 429 or an unexpected
// response almost always means Cloudflare rate-limited the client or
// changed its (unofficial) API, and the remedy is importing a wgcf
// profile, not retrying. Every failure path in this file funnels through
// registrationFailed so the message stays consistent.
const registrationFailedGuidance = "Cloudflare rate-limited the registration, or Cloudflare changed its API — try importing a wgcf profile instead"

const (
	warpTLSHandshakeTimeout = 10 * time.Second
	warpDialTimeout         = 30 * time.Second
	warpHTTPTimeout         = 60 * time.Second
)

// Keypair is a locally generated X25519 WireGuard keypair. The private
// key NEVER leaves the device — only the public key is sent to
// Cloudflare (in the register body). Both keys are base64 (standard
// encoding, 44 chars), the same format wgcf and Wasla's WireGuard bean
// use.
type Keypair struct {
	PrivateKey string
	PublicKey  string
}

// GenerateKeypair generates a fresh X25519 keypair from crypto/rand.
func GenerateKeypair() (Keypair, error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return Keypair{}, fmt.Errorf("generate warp keypair: %w", err)
	}
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return Keypair{}, fmt.Errorf("generate warp keypair: %w", err)
	}
	return Keypair{
		PrivateKey: base64.StdEncoding.EncodeToString(priv[:]),
		PublicKey:  base64.StdEncoding.EncodeToString(pub),
	}, nil
}

// Account is the Cloudflare account block of a device record. The v2
// API names the type field "account_type" (free/limited/unlimited/team);
// older clients saw "type" (free/plus) — both are accepted, and
// WarpPlus is honoured too, so the GUI's Free/Plus display does not
// depend on which spelling the API currently uses.
type Account struct {
	AccountType string  `json:"account_type"`
	Type        string  `json:"type"`
	License     *string `json:"license,omitempty"`
	WarpPlus    *bool   `json:"warp_plus,omitempty"`
}

// NormalizedType returns the normalized account type: "plus" or "free"
// (the only two the GUI distinguishes). "unlimited" is WARP+ under
// the v2 naming.
func (a Account) NormalizedType() string {
	if a.WarpPlus != nil && *a.WarpPlus {
		return "plus"
	}
	t := a.AccountType
	if t == "" {
		t = a.Type
	}
	if t == "unlimited" || t == "plus" {
		return "plus"
	}
	if t == "" {
		return "free"
	}
	return t
}

// Endpoint is a peer endpoint from the API: prefer `host` when set, else
// `v4` (fallback `v6`); port is ports[0] when present, else 2408
// (wgcf's WireGuardEndpoint).
type Endpoint struct {
	Host  *string `json:"host,omitempty"`
	V4    string  `json:"v4"`
	V6    string  `json:"v6"`
	Ports []int32 `json:"ports,omitempty"`
}

// Peer is one config peer (the API returns exactly one for WARP).
type Peer struct {
	PublicKey string   `json:"public_key"`
	Endpoint  Endpoint `json:"endpoint"`
}

// Config is the `config` block of a device record.
type Config struct {
	ClientID  string `json:"client_id"`
	Interface struct {
		Addresses struct {
			V4 string `json:"v4"`
			V6 string `json:"v6"`
		} `json:"addresses"`
	} `json:"interface"`
	Peers []Peer `json:"peers"`
}

// Device is a Cloudflare device record: the register/refresh response.
// `id` is the device/account ID, `token` the access token used as
// `Authorization: Bearer` afterwards.
type Device struct {
	ID         string  `json:"id"`
	Token      string  `json:"token"`
	Account    Account `json:"account"`
	Config     Config  `json:"config"`
	KeyType    string  `json:"key_type"`
	TunnelType string  `json:"tunnel_type"`
}

// AddressPrefixes returns the tunnel addresses as WireGuard interface
// prefixes: v4/32 and v6/128 (the wgcf-profile.conf shape).
func (d Device) AddressPrefixes() []string {
	var out []string
	if v4 := d.Config.Interface.Addresses.V4; v4 != "" {
		out = append(out, v4+"/32")
	}
	if v6 := d.Config.Interface.Addresses.V6; v6 != "" {
		out = append(out, v6+"/128")
	}
	return out
}

// ReservedBytes decodes the 3-byte base64 `client_id` into the
// WireGuard `Reserved` field on the peer (DESIGN.md §3.2). A client_id
// that is not exactly 3 bytes is an API-shape change, not something to
// guess at — it fails.
func (d Device) ReservedBytes() ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(d.Config.ClientID)
	if err != nil {
		return nil, fmt.Errorf("warp response: invalid client_id %q: %w", d.Config.ClientID, err)
	}
	if len(raw) != 3 {
		return nil, fmt.Errorf("warp response: client_id decoded to %d bytes, expected 3", len(raw))
	}
	return raw, nil
}

// ResolveEndpoint returns the peer endpoint host and port (wgcf's
// WireGuardEndpoint, split into host + port for the bean).
func (d Device) ResolveEndpoint() (host string, port int, err error) {
	if len(d.Config.Peers) == 0 {
		return "", 0, fmt.Errorf("warp response: no peers in config")
	}
	ep := d.Config.Peers[0].Endpoint
	if ep.Host != nil && *ep.Host != "" {
		host = *ep.Host
	} else {
		host = ep.V4
		if host == "" {
			host = ep.V6
		}
		if host == "" {
			return "", 0, fmt.Errorf("warp response: peer endpoint has no host address")
		}
	}
	// A host that already carries a port (e.g. an IP literal from v4)
	// is split; a bare hostname passes through untouched.
	if h, _, splitErr := net.SplitHostPort(host); splitErr == nil {
		host = h
	}
	port = 2408
	if len(ep.Ports) != 0 {
		port = int(ep.Ports[0])
	}
	return host, port, nil
}

// Client is a WARP registration client bound to one Params set. It owns
// the uTLS transport; use NewClient, not a literal.
type Client struct {
	params Params
	http   *http.Client
}

// NewClient builds a client from params (validate them first with
// Params.Validate, or load them with LoadParams). The transport dials
// TLS with the Android ClientHello spec (TLS 1.2 only, ALPN http/1.1,
// HTTP/2 off, direct dial — a CONNECT proxy would bypass the custom
// DialTLSContext, exactly as in wgcf's DefaultTransport).
func NewClient(params Params) (*Client, error) {
	if err := params.Validate(); err != nil {
		return nil, err
	}
	spec, err := warpClientHelloSpec(params.TLSSpecName)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: warpDialTimeout, KeepAlive: warpDialTimeout}
	transport := &http.Transport{
		Proxy: func(*http.Request) (*url.URL, error) { return nil, nil },
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, address)
		},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS12,
		},
		DialTLSContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return dialWarpTLS(ctx, network, address, spec)
		},
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   warpTLSHandshakeTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &Client{
		params: params,
		http: &http.Client{
			Transport: cloudflareResponseTransport{base: transport},
			Timeout:   warpHTTPTimeout,
		},
	}, nil
}

// cloudflareResponseTransport matches the OkHttp request headers emitted
// by the Android client (copied from wgcf's cloudflareResponseTransport):
// no Accept header, Connection: Keep-Alive, and
// "application/json; charset=UTF-8" for JSON bodies.
type cloudflareResponseTransport struct {
	base http.RoundTripper
}

func (t cloudflareResponseTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.Header.Del("Accept")
	req.Header.Set("Connection", "Keep-Alive")
	if ct, _, err := mime.ParseMediaType(req.Header.Get("Content-Type")); err == nil && ct == "application/json" {
		req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	}
	return t.base.RoundTrip(req)
}

var warpSessionCache = utls.NewLRUClientSessionCache(64)

func dialWarpTLS(ctx context.Context, network, address string, spec *utls.ClientHelloSpec) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: warpDialTimeout, KeepAlive: warpDialTimeout}
	rawConn, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	serverName, _, err := net.SplitHostPort(address)
	if err != nil {
		rawConn.Close()
		return nil, fmt.Errorf("split TLS address: %w", err)
	}
	handshakeCtx, cancel := context.WithTimeout(ctx, warpTLSHandshakeTimeout)
	defer cancel()
	tlsConn, err := handshakeWarpTLS(handshakeCtx, rawConn, serverName, spec)
	if err != nil {
		rawConn.Close()
		return nil, err
	}
	return tlsConn, nil
}

func handshakeWarpTLS(ctx context.Context, rawConn net.Conn, serverName string, spec *utls.ClientHelloSpec) (*utls.UConn, error) {
	uConfig := &utls.Config{
		ServerName:         serverName,
		ClientSessionCache: warpSessionCache,
		MinVersion:         utls.VersionTLS12,
		MaxVersion:         utls.VersionTLS12,
		NextProtos:         []string{"http/1.1"},
	}
	uConn := utls.UClient(rawConn, uConfig, utls.HelloCustom)
	if err := uConn.ApplyPreset(spec); err != nil {
		return nil, fmt.Errorf("apply WARP TLS fingerprint: %w", err)
	}
	// Conscrypt leaves the session ID empty on a fresh TLS 1.2
	// connection. uTLS normally generates one for every custom
	// ClientHello, so clear it before session lookup and restore it
	// only when a cached ticket is used (wgcf's handshakeWarpTLS).
	uConn.HandshakeState.Hello.SessionId = nil
	if err := uConn.BuildHandshakeState(); err != nil {
		return nil, fmt.Errorf("build WARP TLS ClientHello: %w", err)
	}
	if warpSessionTicketPresent(uConn) {
		sessionID := make([]byte, 32)
		if _, err := rand.Read(sessionID); err != nil {
			return nil, fmt.Errorf("generate TLS session ID: %w", err)
		}
		uConn.HandshakeState.Hello.SessionId = sessionID
		if err := uConn.MarshalClientHello(); err != nil {
			return nil, fmt.Errorf("marshal resumed WARP TLS ClientHello: %w", err)
		}
	}
	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("WARP TLS handshake: %w", err)
	}
	return uConn, nil
}

func warpSessionTicketPresent(conn *utls.UConn) bool {
	for _, ext := range conn.Extensions {
		if ticket, ok := ext.(*utls.SessionTicketExtension); ok {
			return len(ticket.Ticket) != 0
		}
	}
	return false
}

// warpClientHelloSpec returns the uTLS ClientHello spec for the named
// TLS spec. Only "warp-android" exists: the spec copied verbatim from
// wgcf main (cloudflare/api.go, warpClientHelloSpec) — TLS 1.2 only,
// two ECDHE/AES-256-GCM suites, null compression, the Android
// extension order. A unit test pins every field of this spec: the fake
// API server in the tests cannot validate the ClientHello the way
// Cloudflare does, so the spec itself is the contract.
func warpClientHelloSpec(name string) (*utls.ClientHelloSpec, error) {
	if name != "warp-android" {
		return nil, fmt.Errorf("unknown warp TLS spec %q", name)
	}
	return &utls.ClientHelloSpec{
		TLSVersMin: utls.VersionTLS12,
		TLSVersMax: utls.VersionTLS12,
		CipherSuites: []uint16{
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		},
		CompressionMethods: []uint8{0},
		Extensions: []utls.TLSExtension{
			&utls.SNIExtension{},
			&utls.ExtendedMasterSecretExtension{},
			&utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateNever},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{
				utls.X25519,
				utls.CurveP256,
				utls.CurveP384,
			}},
			&utls.SupportedPointsExtension{SupportedPoints: []uint8{0}},
			&utls.SessionTicketExtension{},
			&utls.ALPNExtension{AlpnProtocols: []string{"http/1.1"}},
			&utls.StatusRequestExtension{},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.ECDSAWithP256AndSHA256,
				utls.PSSWithSHA256,
				utls.PKCS1WithSHA256,
				utls.ECDSAWithP384AndSHA384,
				utls.PSSWithSHA384,
				utls.PKCS1WithSHA384,
				utls.PSSWithSHA512,
				utls.PKCS1WithSHA512,
				utls.PKCS1WithSHA1,
			}},
			&utls.UtlsPaddingExtension{GetPaddingLen: utls.BoringPaddingStyle},
		},
	}, nil
}

// registerRequest is the v2 register body (wgcf's registrationRequest,
// openapi Register_Request). v2 does NOT send `warp_enabled` / `type`
// (older wgcf did) — see openapi-spec.yml. `tos` is the current time:
// the date the user agreed to Cloudflare's ToS (the GUI links the ToS
// next to the Register button).
type registerRequest struct {
	FCMToken     string  `json:"fcm_token"`
	InstallID    string  `json:"install_id"`
	Key          string  `json:"key"`
	Locale       string  `json:"locale"`
	Model        *string `json:"model"`
	TOS          *string `json:"tos"`
	SerialNumber string  `json:"serial_number"`
	OSVersion    *string `json:"os_version"`
	KeyType      *string `json:"key_type"`
	TunnelType   *string `json:"tunnel_type"`
}

// Registration is the result of a fresh registration: the device record
// plus the locally generated private key (which the API never sees).
type Registration struct {
	Device     Device
	PrivateKey string
}

// Register registers a fresh device: generates a keypair locally,
// POSTs /{version}/reg (no auth), and returns the device record plus
// the private key. modelOverride, when non-empty, replaces the params
// model string (the CLI --model flag). The caller owns the private key
// from here on — it is stored with the profile like an SSH password and
// never logged.
func (c *Client) Register(ctx context.Context, modelOverride string) (Registration, error) {
	keys, err := GenerateKeypair()
	if err != nil {
		return Registration{}, err
	}
	model := c.params.Model
	if modelOverride != "" {
		model = modelOverride
	}
	tos := time.Now().Format(time.RFC3339Nano)
	osVersion, keyType, tunnelType := c.params.OSVersion, c.params.KeyType, c.params.TunnelType
	body, err := json.Marshal(registerRequest{
		FCMToken:     "",
		InstallID:    "",
		Key:          keys.PublicKey,
		Locale:       c.params.Locale,
		Model:        &model,
		TOS:          &tos,
		SerialNumber: "",
		OSVersion:    &osVersion,
		KeyType:      &keyType,
		TunnelType:   &tunnelType,
	})
	if err != nil {
		return Registration{}, fmt.Errorf("warp register: encode request: %w", err)
	}
	var device Device
	if err := c.do(ctx, http.MethodPost, c.regURL(), "", body, &device); err != nil {
		return Registration{}, err
	}
	if device.ID == "" || device.Token == "" {
		return Registration{}, fmt.Errorf("warp register: response had no device id or token (%s)", registrationFailedGuidance)
	}
	return Registration{Device: device, PrivateKey: keys.PrivateKey}, nil
}

// Refresh re-fetches the device record (GET /{version}/reg/{id},
// Bearer token) — the peer endpoint / addresses without re-registering.
func (c *Client) Refresh(ctx context.Context, deviceID, token string) (Device, error) {
	var device Device
	if err := c.do(ctx, http.MethodGet, c.regURL()+"/"+deviceID, token, nil, &device); err != nil {
		return Device{}, err
	}
	return device, nil
}

// BindLicense binds a WARP+ license key to a device
// (PATCH /{version}/reg/{id} with {"license": key}, Bearer token).
// Call this ONLY on a fresh registration, never on an account that
// already connected: the Cloudflare-side WARP+ bug (DESIGN.md §3.1,
// wgcf README issue #85) means an already-connected account cannot
// gain WARP+ by binding a key afterwards — it needs a new registration
// first. Returns the updated device record.
func (c *Client) BindLicense(ctx context.Context, deviceID, token, licenseKey string) (Device, error) {
	body, err := json.Marshal(map[string]string{"license": licenseKey})
	if err != nil {
		return Device{}, fmt.Errorf("warp bind license: encode request: %w", err)
	}
	var device Device
	if err := c.do(ctx, http.MethodPatch, c.regURL()+"/"+deviceID, token, body, &device); err != nil {
		return Device{}, err
	}
	return device, nil
}

// DeleteDevice deletes the device (DELETE /{version}/reg/{id}, Bearer
// token). The device can also be removed from the 1.1.1.1 app.
func (c *Client) DeleteDevice(ctx context.Context, deviceID, token string) error {
	return c.do(ctx, http.MethodDelete, c.regURL()+"/"+deviceID, token, nil, nil)
}

func (c *Client) regURL() string {
	return strings.TrimSuffix(c.params.BaseURL, "/") + "/" + c.params.APIVersion + "/reg"
}

// do sends one API request, checks the status, and decodes the JSON
// response into out (nil out skips decoding). Non-2xx responses fail
// with the status, a body snippet, and the registration guidance —
// never a bare status code.
func (c *Client) do(ctx context.Context, method, url, token string, body []byte, out any) error {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return fmt.Errorf("warp request: %w", err)
	}
	req.Header.Set("User-Agent", c.params.UserAgent)
	req.Header.Set("CF-Client-Version", c.params.CFClientVersion)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("warp request to %s failed: %w (%s)", url, err, registrationFailedGuidance)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return fmt.Errorf("warp response: read body: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("warp request failed (HTTP %d): %s (%s)", resp.StatusCode, truncateForError(raw), registrationFailedGuidance)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("warp response: unexpected JSON (%s): %w (%s)", truncateForError(raw), err, registrationFailedGuidance)
	}
	return nil
}

func truncateForError(raw []byte) string {
	s := strings.TrimSpace(string(raw))
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	if s == "" {
		return "(empty response body)"
	}
	return s
}
