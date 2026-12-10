package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"

	"grpc_server"
	"grpc_server/gen"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/experimental/v2rayapi"

	"log"
)

type server struct {
	grpc_server.BaseServer
}

func (s *server) Start(ctx context.Context, in *gen.LoadConfigReq) (out *gen.ErrorResp, _ error) {
	var err error

	defer func() {
		out = &gen.ErrorResp{}
		if err != nil {
			out.Error = err.Error()
			instance = nil
			instanceCancel = nil
			instanceStats = nil
			instanceTraffic = nil
		}
	}()

	if grpc_server.Debug {
		log.Println("Start:", in.CoreConfig)
	}

	if instance != nil {
		err = errors.New("instance already started")
		return
	}

	var statsOutbounds []string
	if in.StatsOutbounds != nil {
		statsOutbounds = in.StatsOutbounds
	}

	instance, instanceCancel, instanceStats, instanceTraffic, err = createBox([]byte(in.CoreConfig), statsOutbounds)

	return
}

func (s *server) Stop(ctx context.Context, in *gen.EmptyReq) (out *gen.ErrorResp, _ error) {
	var err error

	defer func() {
		out = &gen.ErrorResp{}
		if err != nil {
			out.Error = err.Error()
		}
	}()

	if instance == nil {
		return
	}

	instanceCancel()
	err = instance.Close()

	instance = nil
	instanceCancel = nil
	instanceStats = nil
	instanceTraffic = nil

	return
}

func (s *server) Test(ctx context.Context, in *gen.TestReq) (out *gen.TestResp, _ error) {
	var err error
	out = &gen.TestResp{Ms: 0}

	defer func() {
		if err != nil {
			out.Error = err.Error()
		}
	}()

	if in.Mode == gen.TestMode_UrlTest {
		var i *box.Box
		var cancel context.CancelFunc
		if in.Config != nil {
			// Test instance (no traffic stats attached). A test box gets
			// its own temp cache file (see createTestBox): sharing the
			// main box's ./cache.db fails at start with
			// "initialize cache-file: timeout" while a profile runs.
			var cleanup func()
			i, cancel, cleanup, err = createTestBox([]byte(in.Config.CoreConfig))
			if i != nil {
				defer cleanup()
				defer i.Close()
				defer cancel()
			}
			if err != nil {
				return
			}
		} else {
			// Test running instance
			i = instance
			if i == nil {
				return
			}
		}
		// Latency (measured through the proxy, same RTT semantics as before).
		var ms int32
		ms, err = grpc_server.UrlTest(grpc_server.CreateProxyHttpClient(i), in.Url, in.Timeout)
		out.Ms = ms
	} else if in.Mode == gen.TestMode_TcpPing {
		var ms int32
		ms, err = grpc_server.TcpPing(in.Address, in.Timeout)
		out.Ms = ms
	} else if in.Mode == gen.TestMode_FullTest {
		i, cancel, cleanup, err := createTestBox([]byte(in.Config.CoreConfig))
		if i != nil {
			defer cleanup()
			defer i.Close()
			defer cancel()
		}
		if err != nil {
			return
		}
		return grpc_server.DoFullTest(ctx, in, i)
	}

	return
}

func (s *server) QueryStats(ctx context.Context, in *gen.QueryStatsReq) (out *gen.QueryStatsResp, _ error) {
	out = &gen.QueryStatsResp{}

	if instance != nil && instanceStats != nil {
		name := fmt.Sprintf("outbound>>>%s>>>traffic>>>%s", in.Tag, in.Direct)
		resp, err := instanceStats.QueryStats(ctx, &v2rayapi.QueryStatsRequest{
			Patterns: []string{name},
			// Reset the counter after reading: the GUI accumulates the
			// returned value into its running total every tick
			// (TrafficLooper::update_stats), so it needs a per-interval
			// delta, not the cumulative total since core start. Without
			// this, totals inflate roughly quadratically with uptime.
			Reset_: true,
		})
		if err == nil {
			for _, stat := range resp.Stat {
				if stat.Name == name {
					out.Traffic = stat.Value
					break
				}
			}
		}
	}

	return
}

// ListConnections returns the live + recently closed connections in the
// JSON format MainWindow::refresh_connection_list expects:
// [{ID, Tag, Start, End, Dest, RDest}]. The data comes from the
// trafficcontrol.Manager attached to the router in createBox (same
// AppendTracker mechanism as the traffic stats service). This was an
// unimplemented stub since the sing-box switch, so the Connection
// tab never showed rows; upstream sing-box 1.14 tracks connections via
// the traffic control manager, which is what we read here.
func (s *server) ListConnections(ctx context.Context, in *gen.EmptyReq) (*gen.ListConnectionsResp, error) {
	out := &gen.ListConnectionsResp{NekorayConnectionsJson: "[]"}
	if instance == nil || instanceTraffic == nil {
		return out, nil
	}

	// Field names must match refresh_connection_list: ID (int), Tag
	// (outbound tag), Start/End (unix seconds, End 0 = still active),
	// Dest (destination addr) and RDest (sniffed domain, "" when it is
	// the same as the destination).
	type connEntry struct {
		ID    int32  `json:"ID"`
		Tag   string `json:"Tag"`
		Start int64  `json:"Start"`
		End   int64  `json:"End"`
		Dest  string `json:"Dest"`
		RDest string `json:"RDest"`
	}
	toEntry := func(md *trafficcontrol.TrackerMetadata, end int64) connEntry {
		// Stable int ID for the GUI's row identity (UUIDs are not ints).
		hash := fnv.New32a()
		_, _ = hash.Write([]byte(md.ID.String()))
		rdest := ""
		if domain := md.Metadata.Domain; domain != "" && domain != md.Metadata.Destination.Fqdn {
			rdest = domain
		}
		return connEntry{
			ID:    int32(hash.Sum32()),
			Tag:   md.Outbound,
			Start: md.CreatedAt.Unix(),
			End:   end,
			Dest:  md.Metadata.Destination.String(),
			RDest: rdest,
		}
	}

	var list []connEntry
	for _, md := range instanceTraffic.Connections() {
		if md.OutboundType == "dns" {
			continue
		}
		list = append(list, toEntry(md, 0))
	}
	// Recently closed connections, newest first (ClosedConnections
	// returns oldest first); the GUI shows them with the history icon.
	closed := instanceTraffic.ClosedConnections()
	for i := len(closed) - 1; i >= 0; i-- {
		md := closed[i]
		if md.OutboundType == "dns" {
			continue
		}
		list = append(list, toEntry(md, md.ClosedAt.Unix()))
	}
	data, err := json.Marshal(list)
	if err != nil {
		return out, nil
	}
	out.NekorayConnectionsJson = string(data)
	return out, nil
}
