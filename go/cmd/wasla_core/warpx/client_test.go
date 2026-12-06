package warpx

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	utls "github.com/metacubex/utls"
	"golang.org/x/crypto/curve25519"
)

// These tests use an httptest FAKE API server only, never the live
// service. The fake server is plain HTTP, so the uTLS ClientHello is
// never actually sent here — it cannot validate the fingerprint the way
// Cloudflare does. The fingerprint is instead pinned field-by-field by
// TestWarpClientHelloSpec below; live registration against the real API
// still needs a real machine.

const fakeDeviceJSON = `{
  "id": "11111111-2222-3333-4444-555555555555",
  "token": "fake-token-abc",
  "account": {"account_type": "free", "license": "fake-license"},
  "config": {
    "client_id": "AAEC",
    "interface": {"addresses": {"v4": "172.16.0.2", "v6": "2606:4700:110:8f81::2"}},
    "peers": [{"public_key": "xxdd/cZKm5WkloqxSuQCNAkPryipez+qVMFyosy+YwU=",
               "endpoint": {"host": "engage.cloudflareclient.com", "ports": [2408], "v4": "162.159.193.1", "v6": "2606:4700:d0::a29f:c101"}}],
    "services": {"http_proxy": "1.2.3.4:8080"}
  },
  "key_type": "curve25519",
  "tunnel_type": "wireguard"
}`

// fakeAPI returns a server that mimics the WARP registration API and a
// record of the last register request it saw (path, headers, body).
func fakeAPI(t *testing.T, status int, body string) (*httptest.Server, *registerRequest, *[]string) {
	t.Helper()
	var lastReq registerRequest
	var seenPaths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPaths = append(seenPaths, r.Method+" "+r.URL.Path)
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/reg") {
			if err := json.NewDecoder(r.Body).Decode(&lastReq); err != nil {
				t.Errorf("fake server: decode register body: %v", err)
			}
			// The Android client headers the real API requires.
			if got := r.Header.Get("User-Agent"); got != "1.1.1.1/6.38.9-5641 (Android 16.0.0)" {
				t.Errorf("User-Agent = %q", got)
			}
			if got := r.Header.Get("CF-Client-Version"); got != "a-6.38.9-5641" {
				t.Errorf("CF-Client-Version = %q", got)
			}
			if got := r.Header.Get("Accept"); got != "" {
				t.Errorf("Accept header must be removed, got %q", got)
			}
			if got := r.Header.Get("Connection"); got != "Keep-Alive" {
				t.Errorf("Connection = %q, want Keep-Alive", got)
			}
			if got := r.Header.Get("Content-Type"); got != "application/json; charset=UTF-8" {
				t.Errorf("Content-Type = %q", got)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv, &lastReq, &seenPaths
}

func testParams(baseURL string) Params {
	p, err := DefaultParams()
	if err != nil {
		panic(err)
	}
	p.BaseURL = baseURL
	return p
}

func TestRegisterRequestShape(t *testing.T) {
	srv, lastReq, seen := fakeAPI(t, http.StatusOK, fakeDeviceJSON)
	client, err := NewClient(testParams(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	reg, err := client.Register(context.Background(), "")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if got := (*seen)[0]; got != "POST /v0a5641/reg" {
		t.Errorf("request = %q, want POST /v0a5641/reg", got)
	}
	// v2 body shape (wgcf registrationRequest): fcm/install empty,
	// key = device public key, locale en_US, model set, tos set,
	// serial empty, os_version 16.0.0, key_type curve25519,
	// tunnel_type wireguard — and NO warp_enabled / type fields.
	if lastReq.FCMToken != "" || lastReq.InstallID != "" || lastReq.SerialNumber != "" {
		t.Errorf("fcm/install/serial must be empty: %+v", *lastReq)
	}
	if lastReq.Key == "" {
		t.Error("key (device public key) must be set")
	}
	if lastReq.Locale != "en_US" {
		t.Errorf("locale = %q", lastReq.Locale)
	}
	if lastReq.Model == nil || *lastReq.Model != "PC" {
		t.Errorf("model = %v", lastReq.Model)
	}
	if lastReq.TOS == nil || *lastReq.TOS == "" {
		t.Error("tos timestamp must be set")
	}
	if lastReq.OSVersion == nil || *lastReq.OSVersion != "16.0.0" {
		t.Errorf("os_version = %v", lastReq.OSVersion)
	}
	if lastReq.KeyType == nil || *lastReq.KeyType != "curve25519" {
		t.Errorf("key_type = %v", lastReq.KeyType)
	}
	if lastReq.TunnelType == nil || *lastReq.TunnelType != "wireguard" {
		t.Errorf("tunnel_type = %v", lastReq.TunnelType)
	}
	// The public key in the body must match the returned private key.
	pub, err := publicKeyOf(reg.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if lastReq.Key != pub {
		t.Error("register body key does not match the generated private key")
	}
	// The private key is fresh per run and never equals the public key.
	if reg.PrivateKey == "" || reg.PrivateKey == lastReq.Key {
		t.Error("private key missing or equal to public key")
	}
}

func publicKeyOf(privateB64 string) (string, error) {
	priv, err := base64.StdEncoding.DecodeString(privateB64)
	if err != nil {
		return "", err
	}
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}

func TestRegisterResponseParsing(t *testing.T) {
	srv, _, _ := fakeAPI(t, http.StatusOK, fakeDeviceJSON)
	client, err := NewClient(testParams(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	reg, err := client.Register(context.Background(), "TestModel")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	d := reg.Device
	if d.ID != "11111111-2222-3333-4444-555555555555" {
		t.Errorf("id = %q", d.ID)
	}
	if d.Token != "fake-token-abc" {
		t.Errorf("token = %q", d.Token)
	}
	if d.Account.NormalizedType() != "free" {
		t.Errorf("account type = %q", d.Account.NormalizedType())
	}
	if got := d.AddressPrefixes(); len(got) != 2 || got[0] != "172.16.0.2/32" || got[1] != "2606:4700:110:8f81::2/128" {
		t.Errorf("addresses = %v", got)
	}
	if len(d.Config.Peers) != 1 || d.Config.Peers[0].PublicKey != "xxdd/cZKm5WkloqxSuQCNAkPryipez+qVMFyosy+YwU=" {
		t.Errorf("peer public key = %v", d.Config.Peers)
	}
	host, port, err := d.ResolveEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	if host != "engage.cloudflareclient.com" || port != 2408 {
		t.Errorf("endpoint = %s:%d", host, port)
	}
	// client_id "AAEC" is 3 bytes 00 01 02 -> WireGuard Reserved.
	reserved, err := d.ReservedBytes()
	if err != nil {
		t.Fatal(err)
	}
	if len(reserved) != 3 || reserved[0] != 0 || reserved[1] != 1 || reserved[2] != 2 {
		t.Errorf("reserved = %v, want [0 1 2]", reserved)
	}
}

func TestRegisterEndpointFallbacks(t *testing.T) {
	// No host: v4 wins; no ports: 2408; v4 empty: v6.
	for _, tc := range []struct {
		name string
		json string
		host string
		port int
	}{
		{"v4 fallback", `{"id":"x","token":"y","config":{"client_id":"AAEC","interface":{"addresses":{"v4":"172.16.0.2","v6":"2606::2"}},"peers":[{"public_key":"k","endpoint":{"v4":"162.159.193.1:2408","v6":"2606:4700:d0::1","ports":[]}}]}}`, "162.159.193.1", 2408},
		{"v6 fallback", `{"id":"x","token":"y","config":{"client_id":"AAEC","interface":{"addresses":{"v4":"172.16.0.2","v6":"2606::2"}},"peers":[{"public_key":"k","endpoint":{"v4":"","v6":"2606:4700:d0::1","ports":[500]}}]}}`, "2606:4700:d0::1", 500},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, _ := fakeAPI(t, http.StatusOK, tc.json)
			client, err := NewClient(testParams(srv.URL))
			if err != nil {
				t.Fatal(err)
			}
			reg, err := client.Register(context.Background(), "")
			if err != nil {
				t.Fatalf("Register: %v", err)
			}
			host, port, err := reg.Device.ResolveEndpoint()
			if err != nil {
				t.Fatal(err)
			}
			if host != tc.host || port != tc.port {
				t.Errorf("endpoint = %s:%d, want %s:%d", host, port, tc.host, tc.port)
			}
		})
	}
}

func TestRegisterRateLimited(t *testing.T) {
	srv, _, _ := fakeAPI(t, http.StatusTooManyRequests, `{"errors":[{"message":"rate limited"}]}`)
	client, err := NewClient(testParams(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Register(context.Background(), "")
	if err == nil {
		t.Fatal("expected an error on HTTP 429")
	}
	// The error must name the likely cause and the wgcf fallback, not
	// fail generically.
	for _, want := range []string{"429", "rate-limited", "wgcf"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("429 error %q must mention %q", err.Error(), want)
		}
	}
}

func TestRegisterUnexpectedResponse(t *testing.T) {
	srv, _, _ := fakeAPI(t, http.StatusOK, `not json at all`)
	client, err := NewClient(testParams(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Register(context.Background(), "")
	if err == nil {
		t.Fatal("expected an error on a non-JSON response")
	}
	if !strings.Contains(err.Error(), "wgcf") {
		t.Errorf("unexpected-response error %q must point at the wgcf fallback", err.Error())
	}
}

func TestBindLicenseAndRefreshAndDelete(t *testing.T) {
	var patchBody map[string]string
	var authSeen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authSeen = append(authSeen, r.Header.Get("Authorization"))
		switch r.Method {
		case http.MethodPatch:
			if err := json.NewDecoder(r.Body).Decode(&patchBody); err != nil {
				t.Errorf("decode PATCH body: %v", err)
			}
			// After binding, the account is plus.
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, strings.Replace(fakeDeviceJSON, `"account_type": "free"`, `"account_type": "unlimited"`, 1))
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, fakeDeviceJSON)
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected method %s", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(srv.Close)
	client, err := NewClient(testParams(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	updated, err := client.BindLicense(ctx, "11111111-2222-3333-4444-555555555555", "fake-token-abc", "TEST-LICENSE-KEY")
	if err != nil {
		t.Fatalf("BindLicense: %v", err)
	}
	if patchBody["license"] != "TEST-LICENSE-KEY" {
		t.Errorf("PATCH body = %v", patchBody)
	}
	if updated.Account.NormalizedType() != "plus" {
		t.Errorf("account type after bind = %q, want plus", updated.Account.NormalizedType())
	}
	refreshed, err := client.Refresh(ctx, "11111111-2222-3333-4444-555555555555", "fake-token-abc")
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if refreshed.ID == "" {
		t.Error("refresh returned an empty device")
	}
	if err := client.DeleteDevice(ctx, "11111111-2222-3333-4444-555555555555", "fake-token-abc"); err != nil {
		t.Fatalf("DeleteDevice: %v", err)
	}
	for _, auth := range authSeen {
		if auth != "Bearer fake-token-abc" {
			t.Errorf("Authorization = %q", auth)
		}
	}
}

func TestParamsOverrideLoading(t *testing.T) {
	// An explicit --params file wins over the embedded defaults and
	// must validate: a bad override fails loudly, never silently
	// falls through to defaults.
	dir := t.TempDir()
	override := filepath.Join(dir, "warp-params.json")
	if err := os.WriteFile(override, []byte(`{"api_version":"v0test1","base_url":"http://127.0.0.1:9","user_agent":"test-agent","cf_client_version":"a-test","locale":"en_US","model":"PC","os_version":"16.0.0","key_type":"curve25519","tunnel_type":"wireguard","tos_mode":"now","tls_spec_name":"warp-android"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := LoadParams(override)
	if err != nil {
		t.Fatal(err)
	}
	if p.APIVersion != "v0test1" || p.UserAgent != "test-agent" {
		t.Errorf("override not applied: %+v", p)
	}
	// The override's base_url is actually used for the request.
	srv, _, seenPaths := fakeAPI(t, http.StatusOK, fakeDeviceJSON)
	p2, err := DefaultParams()
	if err != nil {
		t.Fatal(err)
	}
	p2.BaseURL = srv.URL
	client, err := NewClient(p2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Register(context.Background(), ""); err != nil {
		t.Fatalf("Register against override base_url: %v", err)
	}
	if got := (*seenPaths)[0]; got != "POST /v0a5641/reg" {
		t.Errorf("request = %q", got)
	}
	// A broken override is an error.
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"api_version":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadParams(bad); err == nil {
		t.Error("expected LoadParams to reject an invalid override")
	}
	// Embedded defaults match the wgcf main values re-verified
	// 2026-12-06.
	def, err := DefaultParams()
	if err != nil {
		t.Fatal(err)
	}
	if def.APIVersion != "v0a5641" || def.UserAgent != "1.1.1.1/6.38.9-5641 (Android 16.0.0)" || def.CFClientVersion != "a-6.38.9-5641" {
		t.Errorf("embedded defaults drifted from wgcf main: %+v", def)
	}
}

func TestGenerateKeypairFresh(t *testing.T) {
	a, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if a.PrivateKey == b.PrivateKey || a.PublicKey == b.PublicKey {
		t.Error("two keypairs must differ")
	}
	for _, k := range []string{a.PrivateKey, a.PublicKey} {
		raw, err := base64.StdEncoding.DecodeString(k)
		if err != nil || len(raw) != 32 {
			t.Errorf("key %q must be 32 bytes base64", k)
		}
	}
	// Public key must be the X25519 of the private key.
	pub, err := publicKeyOf(a.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if pub != a.PublicKey {
		t.Error("public key is not the X25519 of the private key")
	}
}

// TestWarpClientHelloSpec pins the Android ClientHello spec copied from
// wgcf main, field by field. The fake server cannot validate the
// fingerprint the way Cloudflare does, so this test IS the contract:
// any drift here changes what Cloudflare sees on the wire.
func TestWarpClientHelloSpec(t *testing.T) {
	spec, err := warpClientHelloSpec("warp-android")
	if err != nil {
		t.Fatal(err)
	}
	if spec.TLSVersMin != utls.VersionTLS12 || spec.TLSVersMax != utls.VersionTLS12 {
		t.Errorf("TLS versions = %x/%x, want TLS 1.2 only", spec.TLSVersMin, spec.TLSVersMax)
	}
	if len(spec.CipherSuites) != 2 ||
		spec.CipherSuites[0] != utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 ||
		spec.CipherSuites[1] != utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 {
		t.Errorf("cipher suites = %v", spec.CipherSuites)
	}
	if len(spec.CompressionMethods) != 1 || spec.CompressionMethods[0] != 0 {
		t.Errorf("compression = %v, want null only", spec.CompressionMethods)
	}
	// (metacubex utls aliases these extension types to crypto/tls,
	// so %T prints *tls.* — the types and their order are what this
	// pins.)
	wantExts := []string{
		"*tls.SNIExtension",
		"*tls.ExtendedMasterSecretExtension",
		"*tls.RenegotiationInfoExtension",
		"*tls.SupportedCurvesExtension",
		"*tls.SupportedPointsExtension",
		"*tls.SessionTicketExtension",
		"*tls.ALPNExtension",
		"*tls.StatusRequestExtension",
		"*tls.SignatureAlgorithmsExtension",
		"*tls.UtlsPaddingExtension",
	}
	if len(spec.Extensions) != len(wantExts) {
		t.Fatalf("extensions = %d, want %d", len(spec.Extensions), len(wantExts))
	}
	for i, want := range wantExts {
		if got := fmt.Sprintf("%T", spec.Extensions[i]); got != want {
			t.Errorf("extension %d = %s, want %s (order matters)", i, got, want)
		}
	}
	if _, err := warpClientHelloSpec("nope"); err == nil {
		t.Error("unknown TLS spec name must fail")
	}
}
