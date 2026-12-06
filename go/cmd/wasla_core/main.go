package main

import (
	"fmt"
	"os"

	"grpc_server"

	"github.com/sagernet/sing-box/constant"
)

func main() {
	// Banner on stderr, not stdout: `warp-register` prints ONLY its
	// result JSON on stdout (the GUI parses it), so no subcommand may
	// pollute stdout with a banner.
	fmt.Fprintln(os.Stderr, "sing-box:", constant.Version, "Wasla:", grpc_server.VersionWasla)
	fmt.Fprintln(os.Stderr)

	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "wasla":
			// wasla_core: the desktop GUI drives the core over gRPC.
			grpc_server.RunCore(setupCore, &server{})
			return
		case "run":
			// Minimal sing-box CLI, used by the root VPN script
			// (res/vpn/vpn-run-root.sh runs: ./wasla_core run -c <config>).
			os.Exit(runCLI(os.Args[2:]))
			return
		case "check":
			os.Exit(checkCLI(os.Args[2:]))
			return
		case "warp-register":
			os.Exit(warpRegisterCLI(os.Args[2:]))
			return
		}
	}

	fmt.Fprintln(os.Stderr, "usage: wasla_core wasla | run -c <config.json> | check -c <config.json> | warp-register [--license-key <key>] [--params <path>] [--model <model>]")
	os.Exit(2)
}
