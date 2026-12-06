// Package warpx is Wasla's in-app Cloudflare WARP registration client
// (Phase B of WARP support, DESIGN.md §6 option (b)).
//
// It re-implements the two wgcf steps Wasla needs — register a device and
// build a WireGuard endpoint from the registration — against Cloudflare's
// unofficial registration API (api.cloudflareclient.com). The device
// X25519 keypair is generated locally; the private key NEVER leaves the
// device, only the public key is registered.
//
// The API is unofficial and Cloudflare has changed its constants twice in
// 2026, breaking every third-party client each time (DESIGN.md §3.4).
// The constants therefore live in runtime data, not code: an embedded
// default params file (params.json, go:embed) plus an override file the
// client checks at runtime — see LoadParams for the lookup order. When
// Cloudflare changes the API again, registration breaks until the params
// are updated; the errors in this package say so plainly and point at the
// wgcf-profile import fallback instead of failing generically.
//
// The TLS fingerprint matters as much as the constants: Cloudflare
// answers HTTP 429 to a registration that does not look like the official
// Android app, so the client dials with uTLS (the METACUBEX fork sing-box
// already vendors) using the Android ClientHello spec copied from wgcf
// main (cloudflare/api.go, warpClientHelloSpec), TLS 1.2 only.
//
// Tests use a fake API server only (httptest), never the live service —
// the sandbox cannot reach api.cloudflareclient.com, and live
// registration needs a real machine.
package warpx

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

//go:embed params.json
var defaultParamsJSON []byte

// Params holds the Cloudflare WARP registration API constants. Every
// field is runtime data (embedded defaults + override file) — see
// LoadParams. No field here is a compile-time constant in disguise:
// when Cloudflare changes the API version, headers, or client version,
// only this data changes, not the code.
type Params struct {
	// APIVersion is the version string in the request path, e.g.
	// "v0a5641" (POST https://api.cloudflareclient.com/<version>/reg).
	APIVersion string `json:"api_version"`
	// BaseURL is the API base, e.g. "https://api.cloudflareclient.com".
	BaseURL string `json:"base_url"`
	// UserAgent is sent as the User-Agent header.
	UserAgent string `json:"user_agent"`
	// CFClientVersion is sent as the CF-Client-Version header.
	CFClientVersion string `json:"cf_client_version"`
	// Locale sent in the register body, e.g. "en_US".
	Locale string `json:"locale"`
	// Model is the device model string sent in the register body
	// (wgcf default "PC"); --model overrides it.
	Model string `json:"model"`
	// OSVersion is the three-component normalized Android release
	// sent in the register body, e.g. "16.0.0".
	OSVersion string `json:"os_version"`
	// KeyType sent in the register body, e.g. "curve25519".
	KeyType string `json:"key_type"`
	// TunnelType sent in the register body, e.g. "wireguard".
	TunnelType string `json:"tunnel_type"`
	// TOSMode selects how the `tos` timestamp (the date the user
	// agreed to Cloudflare's ToS) is produced. Only "now" is
	// supported: the current time, RFC 3339 nano (wgcf's
	// util.GetTimestamp). Anything else is rejected at load time.
	TOSMode string `json:"tos_mode"`
	// TLSSpecName names the uTLS ClientHello spec to use. Only
	// "warp-android" exists (the spec copied from wgcf main); the
	// name exists so a future spec can be selected by data, not code.
	TLSSpecName string `json:"tls_spec_name"`
}

// DefaultParams returns the embedded defaults (params.json), as
// re-verified against wgcf main on 2026-12-06 (api_version v0a5641,
// User-Agent 1.1.1.1/6.38.9-5641 (Android 16.0.0)).
func DefaultParams() (Params, error) {
	var p Params
	if err := json.Unmarshal(defaultParamsJSON, &p); err != nil {
		return Params{}, fmt.Errorf("embedded warp params are invalid: %w", err)
	}
	if err := p.Validate(); err != nil {
		return Params{}, err
	}
	return p, nil
}

// Validate rejects a params set that cannot work (empty version/URL,
// unknown tos mode or TLS spec name). It runs on embedded defaults and
// on every override file, so a bad override fails loudly at load time
// instead of producing a confusing API error later.
func (p Params) Validate() error {
	switch {
	case p.APIVersion == "":
		return fmt.Errorf("warp params: api_version is empty")
	case p.BaseURL == "":
		return fmt.Errorf("warp params: base_url is empty")
	case p.UserAgent == "":
		return fmt.Errorf("warp params: user_agent is empty")
	case p.CFClientVersion == "":
		return fmt.Errorf("warp params: cf_client_version is empty")
	case p.TOSMode != "now":
		return fmt.Errorf("warp params: unsupported tos_mode %q (only \"now\" is supported)", p.TOSMode)
	case p.TLSSpecName != "warp-android":
		return fmt.Errorf("warp params: unsupported tls_spec_name %q (only \"warp-android\" is supported)", p.TLSSpecName)
	}
	return nil
}

// LoadParams loads the registration params, in this lookup order
// (first hit wins; later locations are never read):
//
//  1. explicitPath, when non-empty (--params flag): that exact file.
//  2. warp-params.json next to the wasla_core binary (the directory
//     os.Executable() lives in) — the operator override for a shipped
//     install, e.g. a test harness pointing the client at a fake API.
//  3. <user config dir>/wasla/warp-params.json (os.UserConfigDir(),
//     i.e. ~/.config/wasla/warp-params.json on Linux) — the per-user
//     override, e.g. after Cloudflare changes its API constants.
//  4. the embedded defaults (params.json).
//
// A file that exists but fails to parse or validate is an error, not a
// silent fall-through to defaults: a broken override must not masquerade
// as the defaults working.
func LoadParams(explicitPath string) (Params, error) {
	if explicitPath != "" {
		return loadParamsFile(explicitPath)
	}
	if exe, err := os.Executable(); err == nil {
		if p, err := loadParamsFileIfExists(filepath.Join(filepath.Dir(exe), "warp-params.json")); err != nil {
			return Params{}, err
		} else if p != nil {
			return *p, nil
		}
	}
	if dir, err := os.UserConfigDir(); err == nil {
		if p, err := loadParamsFileIfExists(filepath.Join(dir, "wasla", "warp-params.json")); err != nil {
			return Params{}, err
		} else if p != nil {
			return *p, nil
		}
	}
	return DefaultParams()
}

func loadParamsFileIfExists(path string) (*Params, error) {
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("warp params: stat %s: %w", path, err)
	}
	p, err := loadParamsFile(path)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func loadParamsFile(path string) (Params, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Params{}, fmt.Errorf("warp params: read %s: %w", path, err)
	}
	var p Params
	if err := json.Unmarshal(raw, &p); err != nil {
		return Params{}, fmt.Errorf("warp params: parse %s: %w", path, err)
	}
	if err := p.Validate(); err != nil {
		return Params{}, fmt.Errorf("warp params: %s: %w", path, err)
	}
	return p, nil
}
