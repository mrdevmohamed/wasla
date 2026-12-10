package main

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"grpc_server"
	"wasla_core/sshx"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/experimental/v2rayapi"
	"github.com/sagernet/sing-box/include"
	singlog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
)

// Current core instance (package-level, like the old core_box.go).
var instance *box.Box
var instanceCancel context.CancelFunc
var instanceStats *v2rayapi.StatsService
var instanceTraffic *trafficcontrol.Manager

// coreContext returns a context carrying the sing-box service registries
// (inbound/outbound/endpoint/DNS/service/certificate-provider), which
// box.New requires. Same pattern as experimental/libbox and cmd/sing-box.
func coreContext() context.Context {
	ctx := context.Background()
	outboundRegistry := include.OutboundRegistry()
	// WASLA-2b: include.OutboundRegistry() registers the stock ssh
	// outbound; re-registering "ssh" replaces it (Registry.register
	// overwrites by type name), so wasla_core's `ssh` type is the
	// custom sshx outbound. It is stock-compatible when no transport
	// is set, and adds the TLS transport chain otherwise. `wasla_core
	// check` and the run CLI path share this coreContext(), so both
	// see the custom type.
	sshx.RegisterOutbound(outboundRegistry)
	return box.Context(ctx,
		include.InboundRegistry(),
		outboundRegistry,
		include.EndpointRegistry(),
		include.DNSTransportRegistry(),
		include.ServiceRegistry(),
		include.CertificateProviderRegistry(),
	)
}

// parseConfig decodes raw JSON config bytes into option.Options.
func parseConfig(content []byte) (option.Options, error) {
	return json.UnmarshalExtendedContext[option.Options](coreContext(), content)
}

// createBox builds, attaches traffic stats to (when statsOutbounds is
// non-empty) and starts a sing-box instance from raw JSON config.
// It replaces the old boxmain.Create: box.New + instance.Start, with the
// stats service created in-process and attached via Router().AppendTracker
// (no experimental.v2ray_api listen socket needed — see poc-stats).
// It also attaches a trafficcontrol.Manager the same way so the GUI's
// Connection tab can list live connections (see ListConnections).
// Main boxes use the default cache file (./cache.db) and therefore own its
// exclusive lock; short-lived test boxes must use createTestBox instead.
func createBox(configJSON []byte, statsOutbounds []string) (*box.Box, context.CancelFunc, *v2rayapi.StatsService, *trafficcontrol.Manager, error) {
	return createBoxWithCachePath(configJSON, statsOutbounds, "")
}

// createTestBox builds a short-lived box for the Test RPC (UrlTest and
// FullTest). It is createBox with an isolated cache file: every box created
// with a PlatformLogWriter gets a cache-file service (sing-box box.go:154)
// whose default path is "./cache.db", and bbolt opens that file with an
// exclusive lock and a 1s timeout, retrying 10x (cachefile/cache.go:179).
// The running main box holds the lock for its whole lifetime, so a test box
// sharing the path fails at start with "initialize cache-file: timeout" —
// every URL Test failed on every profile while a profile was running. A
// unique temp path per test box removes the contention while keeping the
// PlatformLogWriter, so test-box logs still reach the GUI log. The returned
// cleanup removes the temp file; call it after closing the box.
func createTestBox(configJSON []byte) (*box.Box, context.CancelFunc, func(), error) {
	f, err := os.CreateTemp("", "wasla-test-cache-*.db")
	if err != nil {
		return nil, nil, nil, err
	}
	path := f.Name()
	_ = f.Close()
	// bbolt creates the database itself; drop the empty placeholder so a
	// stale file can never be reused.
	_ = os.Remove(path)
	inst, cancel, _, _, err := createBoxWithCachePath(configJSON, nil, path)
	if err != nil {
		_ = os.Remove(path)
		return nil, nil, nil, err
	}
	return inst, cancel, func() { _ = os.Remove(path) }, nil
}

func createBoxWithCachePath(configJSON []byte, statsOutbounds []string, cachePath string) (*box.Box, context.CancelFunc, *v2rayapi.StatsService, *trafficcontrol.Manager, error) {
	options, err := parseConfig(configJSON)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if options.Log == nil {
		options.Log = &option.LogOptions{}
	}
	options.Log.DisableColor = true
	if cachePath != "" {
		if options.Experimental == nil {
			options.Experimental = &option.ExperimentalOptions{}
		}
		if options.Experimental.CacheFile == nil {
			options.Experimental.CacheFile = &option.CacheFileOptions{}
		}
		options.Experimental.CacheFile.Path = cachePath
	}

	var statsSvc *v2rayapi.StatsService
	if len(statsOutbounds) > 0 {
		statsSvc = v2rayapi.NewStatsService(option.V2RayStatsServiceOptions{
			Enabled:   true,
			Outbounds: statsOutbounds,
		})
	}

	ctx, cancel := context.WithCancel(coreContext())
	inst, err := box.New(box.Options{
		Context:           ctx,
		Options:           options,
		PlatformLogWriter: coreLogWriter,
	})
	if err != nil {
		cancel()
		return nil, nil, nil, nil, err
	}
	if statsSvc != nil {
		inst.Router().AppendTracker(statsSvc)
	}
	trafficManager := trafficcontrol.NewManager()
	inst.Router().AppendTracker(trafficManager)
	if err := inst.Start(); err != nil {
		cancel()
		inst.Close()
		return nil, nil, nil, nil, err
	}
	return inst, cancel, statsSvc, trafficManager, nil
}

// newBoxForCheck builds (but does not start) a sing-box instance for
// config validation — the `check` subcommand equivalent of libbox.CheckConfig.
func newBoxForCheck(ctx context.Context, options option.Options) (*box.Box, error) {
	if options.Log == nil {
		options.Log = &option.LogOptions{}
	}
	options.Log.DisableColor = true
	return box.New(box.Options{
		Context:           ctx,
		Options:           options,
		PlatformLogWriter: coreLogWriter,
	})
}

// defaultDialer returns the N.Dialer of the instance's default outbound.
func defaultDialer(b *box.Box) adapter.Outbound {
	return b.Outbound().Default()
}

// dialThroughBox dials network/addr through the box's default outbound and,
// when the instance has a stats service attached, wraps the connection so
// its traffic is counted (same as the old boxapi.DialContext wrapping).
func dialThroughBox(ctx context.Context, b *box.Box, statsSvc *v2rayapi.StatsService, network, addr string) (net.Conn, error) {
	outbound := defaultDialer(b)
	conn, err := outbound.DialContext(ctx, network, M.ParseSocksaddr(addr))
	if err != nil {
		return nil, err
	}
	if statsSvc != nil {
		conn = statsSvc.RoutedConnection(ctx, conn, adapter.InboundContext{}, nil, outbound)
	}
	return conn, nil
}

// dialContextImpl is the grpc_server.DialContext implementation.
func dialContextImpl(ctx context.Context, specifiedInstance interface{}, network, addr string) (net.Conn, error) {
	if b, ok := specifiedInstance.(*box.Box); ok && b != nil {
		var statsSvc *v2rayapi.StatsService
		if b == instance {
			statsSvc = instanceStats
		}
		return dialThroughBox(ctx, b, statsSvc, network, addr)
	}
	if instance != nil {
		return dialThroughBox(ctx, instance, instanceStats, network, addr)
	}
	return grpc_server.DialContextSystem(ctx, network, addr)
}

// dialUDPImpl is the grpc_server.DialUDP implementation.
func dialUDPImpl(ctx context.Context, specifiedInstance interface{}) (net.PacketConn, error) {
	var b *box.Box
	if v, ok := specifiedInstance.(*box.Box); ok && v != nil {
		b = v
	} else if instance != nil {
		b = instance
	}
	if b == nil {
		return grpc_server.DialUDPSystem(ctx, nil)
	}
	outbound := defaultDialer(b)
	// NB: like the old boxapi.DialUDP, no stats wrapping here — only the
	// TCP dial path wraps connections with the stats service.
	return outbound.ListenPacket(ctx, M.Socksaddr{})
}

// httpClientImpl is the grpc_server.CreateProxyHttpClient implementation:
// an http.Client whose transport dials through the box (or directly when
// there is no instance), mirroring the old boxapi.CreateProxyHttpClient.
func httpClientImpl(specifiedInstance interface{}) *http.Client {
	transport := &http.Transport{
		TLSHandshakeTimeout:   time.Second * 3,
		ResponseHeaderTimeout: time.Second * 3,
	}
	var b *box.Box
	if v, ok := specifiedInstance.(*box.Box); ok && v != nil {
		b = v
	} else {
		b = instance
	}
	if b != nil {
		boxInstance := b
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			var statsSvc *v2rayapi.StatsService
			if boxInstance == instance {
				statsSvc = instanceStats
			}
			return dialThroughBox(ctx, boxInstance, statsSvc, network, addr)
		}
	}
	return &http.Client{Transport: transport}
}

// setupCore wires the grpc_server glue to this core implementation and sets
// up file logging. Called once before the gRPC server starts serving.
func setupCore() {
	setupLog()
	grpc_server.GetCurrentInstance = func() interface{} {
		return instance
	}
	grpc_server.DialContext = dialContextImpl
	grpc_server.DialUDP = dialUDPImpl
	grpc_server.CreateProxyHttpClient = httpClientImpl
}

// ---- logging (replaces neko_log) ----

// coreLogWriter receives sing-box log lines (singlog.PlatformWriter) and writes
// them to stdout and ./wasla.log. It also serves as the std log output.
var coreLogWriter = &fileLogWriter{}

type fileLogWriter struct {
	mu   sync.Mutex
	file *os.File
}

const logMaxSize = 50 * 1024 // same 50 KiB cap as the old neko_log.SetupLog call
const logPath = "./wasla.log"

// setupLog opens ./wasla.log (keeping at most the last logMaxSize bytes, as
// the old SetupLog did) and directs the std logger to coreLogWriter.
func setupLog() {
	coreLogWriter.mu.Lock()
	defer coreLogWriter.mu.Unlock()
	f, err := os.OpenFile(logPath, os.O_RDWR|os.O_APPEND|os.O_CREATE, 0644)
	if err == nil {
		if size, _ := f.Seek(0, io.SeekEnd); size > logMaxSize {
			if _, err := f.Seek(-logMaxSize, io.SeekCurrent); err == nil {
				if oldBytes, err := io.ReadAll(f); err == nil {
					_ = f.Truncate(0)
					_, _ = f.Seek(0, io.SeekStart)
					_, _ = f.Write(oldBytes)
				}
			}
		}
		coreLogWriter.file = f
	}
	// std log goes through the same writer (stdout + file).
	log.SetFlags(log.LstdFlags | log.LUTC)
	log.SetOutput(coreLogWriter)
}

func (w *fileLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	// Strip ANSI escape sequences (e.g. the color codes sing-box's platform
	// formatter emits) so stdout and ./wasla.log stay readable as plain text.
	clean := stripANSI(p)
	if w.file != nil {
		_, _ = w.file.Write(clean)
	}
	if _, err := os.Stdout.Write(clean); err != nil {
		return 0, err
	}
	return len(p), nil
}

// stripANSI removes CSI escape sequences (ESC [ params... final byte).
func stripANSI(p []byte) []byte {
	if len(p) == 0 {
		return p
	}
	out := make([]byte, 0, len(p))
	for i := 0; i < len(p); i++ {
		if p[i] == 0x1b && i+1 < len(p) && p[i+1] == '[' {
			i += 2
			for i < len(p) && (p[i] < 0x40 || p[i] > 0x7e) {
				i++
			}
			continue
		}
		out = append(out, p[i])
	}
	return out
}

// WriteMessage implements singlog.PlatformWriter for sing-box.
// The platform message already carries its level, so no extra prefix.
func (w *fileLogWriter) WriteMessage(level singlog.Level, message string) {
	_, _ = w.Write([]byte(message + "\n"))
}

var _ singlog.PlatformWriter = coreLogWriter
