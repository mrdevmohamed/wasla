package main

// wasla_core warp-register: in-app Cloudflare WARP registration
// (Phase B). The GUI runs this via QProcess (binary at
// QApplication::applicationDirPath() + "/wasla_core") and parses the
// stdout JSON into the WireGuard bean.
//
//	wasla_core warp-register [--license-key <key>] [--params <path>] [--model <model>]
//
// Stdout carries ONLY the result JSON (diagnostics go to stderr), so
// the GUI can parse it without filtering log lines:
//
//	{
//	  "device_id": "...", "token": "...", "account_type": "free",
//	  "addresses": ["172.16.0.2/32", "2606:4700:110:8f81::2/128"],
//	  "peer_public_key": "...",
//	  "endpoint_host": "engage.cloudflareclient.com",
//	  "endpoint_port": 2408,
//	  "client_id": "<base64, 3 bytes>",   // WireGuard `Reserved`
//	  "private_key": "<base64>"           // generated locally, never sent
//	}
//
// --license-key binds a WARP+ license to the FRESH registration only
// (never on an account that already connected — the Cloudflare-side
// WARP+ bug, DESIGN.md §3.1). --params points at a warp-params.json
// override (see warpx.LoadParams for the lookup order). --model
// overrides the params model string.
//
// Exits non-zero with a clear message on failure. The sandbox cannot
// reach api.cloudflareclient.com, so a live registration needs a real
// machine; against a local fake API server use --params with a
// base_url pointing at it.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"wasla_core/warpx"
)

// warpRegisterResult is the stdout JSON. The token and private key are
// secrets: this struct is printed, never logged anywhere else, and the
// GUI stores both like SSH passwords.
type warpRegisterResult struct {
	DeviceID      string   `json:"device_id"`
	Token         string   `json:"token"`
	AccountType   string   `json:"account_type"`
	Addresses     []string `json:"addresses"`
	PeerPublicKey string   `json:"peer_public_key"`
	EndpointHost  string   `json:"endpoint_host"`
	EndpointPort  int      `json:"endpoint_port"`
	ClientID      string   `json:"client_id"`
	PrivateKey    string   `json:"private_key"`
}

func warpRegisterCLI(args []string) int {
	fs := flag.NewFlagSet("warp-register", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	licenseKey := fs.String("license-key", "", "WARP+ license key to bind to the fresh registration (optional)")
	paramsPath := fs.String("params", "", "warp-params.json override path (optional)")
	model := fs.String("model", "", "device model string (optional, overrides params)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "warp-register takes no positional arguments")
		return 2
	}

	params, err := warpx.LoadParams(*paramsPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	client, err := warpx.NewClient(params)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	reg, err := client.Register(ctx, *model)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	device := reg.Device
	// A license key is ALWAYS bound to the fresh registration, before
	// the device ever connects (the WARP+ bug: binding later does not
	// work). Refresh afterwards so account_type reflects the bind.
	if *licenseKey != "" {
		updated, err := client.BindLicense(ctx, device.ID, device.Token, *licenseKey)
		if err != nil {
			fmt.Fprintf(os.Stderr, "registration succeeded (device %s) but binding the license key failed: %v\n", device.ID, err)
			return 1
		}
		// The PATCH response carries the updated account (free ->
		// plus); that is the result. No refresh afterwards: a stale
		// GET must not downgrade the account type the bind just
		// reported.
		device = updated
	}

	host, port, err := device.ResolveEndpoint()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	reserved, err := device.ReservedBytes()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if len(device.Config.Peers) == 0 {
		fmt.Fprintln(os.Stderr, "warp response: no peers in config")
		return 1
	}
	addresses := device.AddressPrefixes()
	if len(addresses) == 0 {
		fmt.Fprintln(os.Stderr, "warp response: no tunnel addresses in config")
		return 1
	}
	out, err := json.Marshal(warpRegisterResult{
		DeviceID:      device.ID,
		Token:         device.Token,
		AccountType:   device.Account.NormalizedType(),
		Addresses:     addresses,
		PeerPublicKey: device.Config.Peers[0].PublicKey,
		EndpointHost:  host,
		EndpointPort:  port,
		ClientID:      base64.StdEncoding.EncodeToString(reserved),
		PrivateKey:    reg.PrivateKey,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "warp-register: encode result:", err)
		return 1
	}
	fmt.Println(string(out))
	return 0
}
