#include "db/ConfigBuilder.hpp"
#include "db/Database.hpp"
#include "fmt/includes.h"
#include "fmt/Preset.hpp"

#include <QApplication>
#include <QFile>
#include <QFileInfo>
#include <QHostAddress>
#include <QJsonDocument>
#include <QMap>
#include <QUrl>

#include <functional>

#define BOX_UNDERLYING_DNS dataStore->core_box_underlying_dns.isEmpty() ? "local" : dataStore->core_box_underlying_dns

namespace WaslaGui {

    QStringList getAutoBypassExternalProcessPaths(const std::shared_ptr<BuildConfigResult> &result) {
        QStringList paths;
        for (const auto &extR: result->extRs) {
            auto path = extR->program;
            if (path.trimmed().isEmpty()) continue;
            paths << path.replace("\\", "/");
        }
        return paths;
    }

    QString genTunName() {
        auto tun_name = "wasla-tun";
#ifdef Q_OS_MACOS
        tun_name = "utun9";
#endif
        return tun_name;
    }

    void MergeJson(QJsonObject &dst, const QJsonObject &src) {
        // 合并
        if (src.isEmpty()) return;
        for (const auto &key: src.keys()) {
            auto v_src = src[key];
            if (dst.contains(key)) {
                auto v_dst = dst[key];
                if (v_src.isObject() && v_dst.isObject()) { // isObject 则合并？
                    auto v_src_obj = v_src.toObject();
                    auto v_dst_obj = v_dst.toObject();
                    MergeJson(v_dst_obj, v_src_obj);
                    dst[key] = v_dst_obj;
                } else {
                    dst[key] = v_src;
                }
            } else if (v_src.isArray()) {
                if (key.startsWith("+")) {
                    auto key2 = SubStrAfter(key, "+");
                    auto v_dst = dst[key2];
                    auto v_src_arr = v_src.toArray();
                    auto v_dst_arr = v_dst.toArray();
                    QJSONARRAY_ADD(v_src_arr, v_dst_arr)
                    dst[key2] = v_src_arr;
                } else if (key.endsWith("+")) {
                    auto key2 = SubStrBefore(key, "+");
                    auto v_dst = dst[key2];
                    auto v_src_arr = v_src.toArray();
                    auto v_dst_arr = v_dst.toArray();
                    QJSONARRAY_ADD(v_dst_arr, v_src_arr)
                    dst[key2] = v_dst_arr;
                } else {
                    dst[key] = v_src;
                }
            } else {
                dst[key] = v_src;
            }
        }
    }

    // Common

    std::shared_ptr<BuildConfigResult> BuildConfig(const std::shared_ptr<ProxyEntity> &ent, bool forTest, bool forExport) {
        auto result = std::make_shared<BuildConfigResult>();
        auto status = std::make_shared<BuildConfigStatus>();
        status->ent = ent;
        status->result = result;
        status->forTest = forTest;
        status->forExport = forExport;

        auto customBean = dynamic_cast<WaslaGui_fmt::CustomBean *>(ent->bean.get());
        if (customBean != nullptr && customBean->core == "internal-full") {
            result->coreConfig = QString2QJsonObject(customBean->config_simple);
        } else {
            BuildConfigSingBox(status);
        }

        // apply custom config
        MergeJson(result->coreConfig, QString2QJsonObject(ent->bean->custom_config));

        return result;
    }

    QString BuildChain(int chainId, const std::shared_ptr<BuildConfigStatus> &status) {
        auto group = profileManager->GetGroup(status->ent->gid);
        if (group == nullptr) {
            status->result->error = QStringLiteral("This profile is not in any group, your data may be corrupted.");
            return {};
        }

        auto resolveChain = [=](const std::shared_ptr<ProxyEntity> &ent) {
            QList<std::shared_ptr<ProxyEntity>> resolved;
            if (ent->type == "chain") {
                auto list = ent->ChainBean()->list;
                std::reverse(std::begin(list), std::end(list));
                for (auto id: list) {
                    resolved += profileManager->GetProfile(id);
                    if (resolved.last() == nullptr) {
                        status->result->error = QStringLiteral("chain missing ent: %1").arg(id);
                        break;
                    }
                    if (resolved.last()->type == "chain") {
                        status->result->error = QStringLiteral("chain in chain is not allowed: %1").arg(id);
                        break;
                    }
                }
            } else {
                resolved += ent;
            };
            return resolved;
        };

        // Make list
        auto ents = resolveChain(status->ent);
        if (!status->result->error.isEmpty()) return {};

        if (group->front_proxy_id >= 0) {
            auto fEnt = profileManager->GetProfile(group->front_proxy_id);
            if (fEnt == nullptr) {
                status->result->error = QStringLiteral("front proxy ent not found.");
                return {};
            }
            ents += resolveChain(fEnt);
            if (!status->result->error.isEmpty()) return {};
        }

        // BuildChain
        QString chainTagOut = BuildChainInternal(0, ents, status);

        // Chain ent traffic stat
        if (ents.length() > 1) {
            status->ent->traffic_data->id = status->ent->id;
            status->ent->traffic_data->tag = chainTagOut.toStdString();
            status->result->outboundStats += status->ent->traffic_data;
        }

        return chainTagOut;
    }

#define DOMAIN_USER_RULE                                                             \
    for (const auto &line: SplitLinesSkipSharp(dataStore->routing->proxy_domain)) {  \
        if (dataStore->routing->dns_routing) status->domainListDNSRemote += line;    \
        status->domainListRemote += line;                                            \
    }                                                                                \
    for (const auto &line: SplitLinesSkipSharp(dataStore->routing->direct_domain)) { \
        if (dataStore->routing->dns_routing) status->domainListDNSDirect += line;    \
        status->domainListDirect += line;                                            \
    }                                                                                \
    for (const auto &line: SplitLinesSkipSharp(dataStore->routing->block_domain)) {  \
        status->domainListBlock += line;                                             \
    }

#define IP_USER_RULE                                                             \
    for (const auto &line: SplitLinesSkipSharp(dataStore->routing->block_ip)) {  \
        status->ipListBlock += line;                                             \
    }                                                                            \
    for (const auto &line: SplitLinesSkipSharp(dataStore->routing->proxy_ip)) {  \
        status->ipListRemote += line;                                            \
    }                                                                            \
    for (const auto &line: SplitLinesSkipSharp(dataStore->routing->direct_ip)) { \
        status->ipListDirect += line;                                            \
    }

    // Allocate a loopback port for one generated object (an endpoint
    // (OpenVPN/WireGuard) SOCKS gateway) that no other port in this config uses. MkPort()
    // asks the OS for a currently-free port, but sequential calls can
    // hand back a port a previous call just released — so re-roll
    // while the port is already used by this config. The port only
    // needs to be consistent within a single generated config (the
    // gateway inbound + socks outbound are emitted together); it is
    // never persisted in a bean or shown in the editor.
    int AllocLocalPort(const std::shared_ptr<BuildConfigStatus> &status) {
        int port = 0;
        do {
            port = MkPort();
        } while (status->usedLocalPorts.contains(port));
        status->usedLocalPorts += port;
        return port;
    }

    QString BuildChainInternal(int chainId, const QList<std::shared_ptr<ProxyEntity>> &ents,
                               const std::shared_ptr<BuildConfigStatus> &status,
                               const QString &tagOverride,
                               const QString &tagPrefix) {
        QString chainTag = "c-" + Int2String(chainId);
        QString chainTagOut;
        bool muxApplied = false;

        QString pastTag;
        int pastExternalStat = 0;
        // Whether the previous ent's object went to `endpoints` (an
        // endpoint bean: OpenVPN/WireGuard) instead of `outbounds`:
        // the chain detour below must be set on whichever array
        // holds it.
        bool pastIsEndpoint = false;
        // The previous (last emitted) ent's bean, for the UDP-detour
        // guard below: a UDP-needing past hop detouring through a
        // TCP-only next hop is structurally impossible.
        std::shared_ptr<WaslaGui_fmt::AbstractBean> pastBean;
        int index = 0;

        for (const auto &ent: ents) {
            // tagOut: v2ray outbound tag for a profile
            // profile2 (in) (global)   tag g-(id)
            // profile1                 tag (chainTag)-(id)
            // profile0 (out)           tag (chainTag)-(id) / single: chainTag=g-(id)
            auto tagOut = chainTag + "-" + Int2String(ent->id);

            // needGlobal: can only contain one?
            bool needGlobal = false;

            // first profile set as global
            auto isFirstProfile = index == ents.length() - 1;
            if (isFirstProfile) {
                needGlobal = true;
                tagOut = "g-" + Int2String(ent->id);
            }

            // last profile set as "proxy"
            if (chainId == 0 && index == 0) {
                needGlobal = false;
                tagOut = "proxy";
            }

            // Route-target builds (host -> profile routing) force an exact
            // tag: the override wins over the g-<id> rename above, so a
            // single-profile call is emitted as route-<id>, not g-<id>.
            // A prefix does the same per member: route-<chainId>-<id>
            // for every member of a chain route target, so each member
            // gets its own outbound and the returned chainTagOut is the
            // chain head tag (index 0, the outermost member).
            if (!tagOverride.isEmpty()) {
                tagOut = tagOverride;
            } else if (!tagPrefix.isEmpty()) {
                tagOut = tagPrefix + "-" + Int2String(ent->id);
            }

            // ignoreConnTag
            if (index != 0) {
                status->result->ignoreConnTag << tagOut;
            }

            if (needGlobal) {
                // A route-target build emits a distinct outbound for this
                // profile even if it is already global under another tag
                // (e.g. g-<id> as the main chain's first profile), so the
                // globalProfiles skip below only applies to plain builds.
                if (tagOverride.isEmpty() && tagPrefix.isEmpty() && status->globalProfiles.contains(ent->id)) {
                    continue;
                }
                if (!status->globalProfiles.contains(ent->id)) status->globalProfiles += ent->id;
            }

            // The tag the past hop detours to: normally this hop's own
            // tag, but a chained endpoint hop (OpenVPN/WireGuard) is
            // reached through its SOCKS gateway (created below), so
            // the past hop detours to the gateway tag instead of the
            // endpoint tag.
            QString nextHopTag = tagOut;
            if (index > 0 && ent->bean->MapsToEndpoint()) {
                nextHopTag = tagOut + "-gw";
            }

            if (index > 0) {
                // chain rules: past
                if (pastExternalStat == 0) {
                    // UDP-detour guard (2026-12-06, WARP live
                    // failure): a UDP-needing past hop — WireGuard
                    // always, OpenVPN with a UDP proto — detouring
                    // through a TCP-only next hop (SSH, HTTP proxy)
                    // can never work. Its handshake is UDP-only and
                    // sing-box answers the detour's ListenPacket with
                    // os.ErrInvalid ("invalid argument"), so the core
                    // spins on that cryptic error forever. Refuse
                    // the build with a message that names the fix
                    // instead of emitting a dead chain. The guard
                    // only fires when the past hop really detours to
                    // this hop: an endpoint next hop is reached
                    // through its SOCKS gateway (UDP-capable, so
                    // e.g. [WARP -> OpenVPN] stays allowed), and
                    // the external-mapping branch below routes
                    // through a mapping inbound, not a detour.
                    if (pastBean != nullptr && pastBean->NeedsUdpDetour() &&
                        !ent->bean->MapsToEndpoint() && !ent->bean->SupportsUdpDetour()) {
                        status->result->error = QObject::tr(
                            "%1 cannot go through %2 — it only supports TCP. Put %1 last in the chain.")
                            .arg(pastBean->DisplayType(), ent->bean->DisplayName());
                        return {};
                    }
                    // The past object may be an endpoint
                    // (OpenVPN/WireGuard) or an outbound; detour lives
                    // on whichever array holds it. The target is
                    // nextHopTag (the next hop's tag, or its gateway
                    // tag for a chained endpoint hop).
                    if (pastIsEndpoint) {
                        auto replaced = status->endpoints.last().toObject();
                        replaced["detour"] = nextHopTag;
                        status->endpoints.removeLast();
                        status->endpoints += replaced;
                    } else {
                        auto replaced = status->outbounds.last().toObject();
                        replaced["detour"] = nextHopTag;
                        status->outbounds.removeLast();
                        status->outbounds += replaced;
                    }
                } else {
                    status->routingRules += QJsonObject{
                        {"inbound", QJsonArray{pastTag + "-mapping"}},
                        {"outbound", nextHopTag},
                    };
                }
            } else {
                // index == 0 means last profile in chain / not chain
                chainTagOut = tagOut;
                status->result->outboundStat = ent->traffic_data;
            }

            // SOCKS gateway for a chained endpoint hop (Jana's design,
            // first built for OpenVPN): an endpoint cannot be dialed
            // like an outbound, so when a preceding hop must go
            // through this tunnel, the core also brings up a local
            // SOCKS5 gateway into it: a socks inbound on
            // 127.0.0.1:<port> with a route rule sending its
            // connections to this endpoint tag, plus a socks outbound at
            // the same port that the preceding hop detours through
            // (nextHopTag above). Pure sing-box primitives, no new
            // protocol code. Only the chain-detour case creates one: a
            // standalone endpoint profile, the outermost hop (index 0),
            // and route targets (single-ent builds, index 0) get no
            // extra listener. Appended here — after the past-detour
            // block above, so outbounds.last()/endpoints.last() there
            // still refer to the past hop's object — and before this
            // hop's own object is emitted below.
            if (index > 0 && ent->bean->MapsToEndpoint()) {
                auto gwPort = AllocLocalPort(status);
                auto gwInTag = tagOut + "-gw-in";
                auto gwTag = tagOut + "-gw";
                status->inbounds += QJsonObject{
                    {"type", "socks"},
                    {"tag", gwInTag},
                    {"listen", "127.0.0.1"},
                    {"listen_port", gwPort},
                };
                // First-match-wins: appended during BuildChain, before
                // the host-route / user / final rules below.
                status->routingRules += QJsonObject{
                    {"inbound", QJsonArray{gwInTag}},
                    {"outbound", tagOut},
                };
                status->outbounds += QJsonObject{
                    {"type", "socks"},
                    {"tag", gwTag},
                    {"server", "127.0.0.1"},
                    {"server_port", gwPort},
                };
                // The gateway is an internal hop, not a profile: hide
                // it from the connection list like the other
                // non-outermost hops.
                status->result->ignoreConnTag << gwTag;
            }

            // chain rules: this
            auto ext_mapping_port = 0;
            auto ext_socks_port = 0;
            auto thisExternalStat = ent->bean->NeedExternal(isFirstProfile);
            if (thisExternalStat < 0) {
                status->result->error = "This configuration cannot be set automatically, please try another.";
                return {};
            }

            // determine port
            if (thisExternalStat > 0) {
                if (ent->type == "custom") {
                    auto bean = ent->CustomBean();
                    if (IsValidPort(bean->mapping_port)) {
                        ext_mapping_port = bean->mapping_port;
                    } else {
                        ext_mapping_port = MkPort();
                    }
                    if (IsValidPort(bean->socks_port)) {
                        ext_socks_port = bean->socks_port;
                    } else {
                        ext_socks_port = MkPort();
                    }
                } else {
                    ext_mapping_port = MkPort();
                    ext_socks_port = MkPort();
                }
            }
            // Record the ports this config already uses so a gateway
            // allocated below never collides with them.
            if (thisExternalStat > 0) {
                status->usedLocalPorts += ext_mapping_port;
                status->usedLocalPorts += ext_socks_port;
            }
            if (thisExternalStat == 2) dataStore->need_keep_vpn_off = true;
            if (thisExternalStat == 1) {
                // mapping
                status->inbounds += QJsonObject{
                    {"type", "direct"},
                    {"tag", tagOut + "-mapping"},
                    {"listen", "127.0.0.1"},
                    {"listen_port", ext_mapping_port},
                    {"override_address", ent->bean->serverAddress},
                    {"override_port", ent->bean->serverPort},
                };
                // no chain rule and not outbound, so need to set to direct
                if (isFirstProfile) {
                    status->routingRules += QJsonObject{
                        {"inbound", QJsonArray{tagOut + "-mapping"}},
                        {"outbound", "direct"},
                    };
                }
            }

            // Outbound (or endpoint: a bean may map to a sing-box
            // endpoint instead, e.g. OpenVPN `openvpn-client` or
            // WireGuard `wireguard` — the object goes to
            // status->endpoints, same tag scheme).

            QJsonObject outbound;
            QJsonObject endpoint;
            bool isEndpoint = false;
            auto stream = GetStreamSettings(ent->bean.get());

            // Extra outbounds the bean emitted (Phase 2a: the stock
            // `http` proxy outbound an ssh profile detours through).
            // Only the non-external path below can return them.
            QJsonArray extraOutbounds;

            if (thisExternalStat > 0) {
                auto extR = ent->bean->BuildExternal(ext_mapping_port, ext_socks_port, thisExternalStat);
                if (extR.program.isEmpty()) {
                    status->result->error = QObject::tr("Core not found: %1").arg(ent->bean->DisplayCoreType());
                    return {};
                }
                if (!extR.error.isEmpty()) { // rejected
                    status->result->error = extR.error;
                    return {};
                }
                extR.tag = ent->bean->DisplayType();
                status->result->extRs.emplace_back(std::make_shared<WaslaGui_fmt::ExternalBuildResult>(extR));

                // SOCKS OUTBOUND
                outbound["type"] = "socks";
                outbound["server"] = "127.0.0.1";
                outbound["server_port"] = ext_socks_port;
            } else {
                const auto coreR = ent->bean->BuildCoreObjSingBox();
                if (coreR.outbound.isEmpty() && coreR.endpoint.isEmpty()) {
                    status->result->error = "unsupported outbound";
                    return {};
                }
                if (!coreR.error.isEmpty()) { // rejected
                    status->result->error = coreR.error;
                    return {};
                }
                outbound = coreR.outbound;
                endpoint = coreR.endpoint;
                isEndpoint = !endpoint.isEmpty();
                extraOutbounds = coreR.extra_outbounds;
            }

            // outbound misc
            if (isEndpoint) {
                endpoint["tag"] = tagOut;
            } else {
                outbound["tag"] = tagOut;
            }
            ent->traffic_data->id = ent->id;
            ent->traffic_data->tag = tagOut.toStdString();
            status->result->outboundStats += ent->traffic_data;

            // mux common
            auto needMux = ent->type == "vmess" || ent->type == "trojan" || ent->type == "vless";
            needMux &= dataStore->mux_concurrency > 0;

            if (stream != nullptr) {
                if (stream->network == "grpc" || stream->network == "quic" || (stream->network == "http" && stream->security == "tls")) {
                    needMux = false;
                }
                if (stream->multiplex_status == 0) {
                    if (!dataStore->mux_default_on) needMux = false;
                } else if (stream->multiplex_status == 1) {
                    needMux = true;
                } else if (stream->multiplex_status == 2) {
                    needMux = false;
                }
            }
            if (ent->type == "vless" && outbound["flow"] != "") {
                needMux = false;
            }

            // common
            // apply domain_strategy (kept, not migrated to domain_resolver
            // in this change — but "AsIs" is rejected by sing-box 1.14,
            // where it is the zero value, so it and "" are omitted).
            // Endpoints have no domain_strategy; skip for them.
            auto outboundDomainStrategy = dataStore->routing->outbound_domain_strategy;
            if (!isEndpoint && !outboundDomainStrategy.isEmpty() && outboundDomainStrategy != "AsIs") {
                outbound["domain_strategy"] = outboundDomainStrategy;
            }
            // apply mux
            if (!muxApplied && needMux) {
                auto muxObj = QJsonObject{
                    {"enabled", true},
                    {"protocol", dataStore->mux_protocol},
                    {"padding", dataStore->mux_padding},
                    {"max_streams", dataStore->mux_concurrency},
                };
                outbound["multiplex"] = muxObj;
                muxApplied = true;
            }

            // apply custom outbound settings (same semantics for an
            // endpoint: merged into the endpoint object).
            if (isEndpoint) {
                MergeJson(endpoint, QString2QJsonObject(ent->bean->custom_outbound));
            } else {
                MergeJson(outbound, QString2QJsonObject(ent->bean->custom_outbound));
            }

            // Bypass Lookup for the first profile
            auto serverAddress = ent->bean->serverAddress;

            auto customBean = dynamic_cast<WaslaGui_fmt::CustomBean *>(ent->bean.get());
            if (customBean != nullptr && customBean->core == "internal") {
                auto server = QString2QJsonObject(customBean->config_simple)["server"].toString();
                if (!server.isEmpty()) serverAddress = server;
            }

            // The dns-direct rule must follow the address actually
            // emitted: a WireGuard bean resolves a domain peer to a
            // literal IP at emission time (system resolver), so the
            // stored domain must not keep the dead engage rule alive.
            // Keyed on the emitted endpoint's peers array (only
            // WireGuard endpoints have one), not on a type string —
            // test_wireguard_chain_udp_detour_validation forbids
            // hardcoded ent->type checks in this file.
            auto effectiveServerAddress = serverAddress;
            if (isEndpoint) {
                // NOTE: read with value(), never operator[]: the non-const
                // operator[] INSERTS a null "peers" key into endpoints
                // that don't have one (e.g. OpenVPN), and sing-box's
                // strict decoder rejects the unknown field — v2.0.11
                // regression (2026-12-11): every start config containing
                // a non-WireGuard endpoint failed to load with
                // `endpoints[0].peers: json: unknown field "peers"`.
                auto peers = endpoint.value("peers").toArray();
                if (!peers.isEmpty()) effectiveServerAddress = peers[0].toObject()["address"].toString();
            }
            if (!IsIpAddress(effectiveServerAddress)) {
                status->domainListDNSDirect += "full:" + effectiveServerAddress;
            }

            // Phase 2c: in payload mode the real sshd is a second
            // domain (transport_ssh_host) that the payload names —
            // it must be resolved directly too, like the front
            // (serverAddress). An empty ssh_host means the front
            // host, which is already covered above. Phase 2d: the
            // same applies to ws/wss — the bridge and the sshd can
            // be different hosts. Phase 2e: the same again for
            // tls+payload — the payload inside the TLS stream names
            // the sshd host.
            if (auto sshBean = dynamic_cast<WaslaGui_fmt::SSHBean *>(ent->bean.get())) {
                if (sshBean->transport_type == "payload" || sshBean->transport_type == "ws" ||
                    sshBean->transport_type == "wss" || sshBean->transport_type == "tls+payload") {
                    auto sshHost = sshBean->transport_ssh_host.trimmed();
                    if (!sshHost.isEmpty() && !IsIpAddress(sshHost)) {
                        status->domainListDNSDirect += "full:" + sshHost;
                    }
                }
            }

            // Phase 2a: emit each extra outbound with its own tag and
            // detour the main outbound through the first one (the ssh
            // outbound dials the sshd via the http proxy's CONNECT).
            // The proxy host is a front endpoint, so it is resolved
            // directly like the profile's own server address.
            for (int i = 0; i < extraOutbounds.size(); i++) {
                QJsonObject extra = extraOutbounds[i].toObject();
                auto extraTag = tagOut + "-http-proxy";
                if (extraOutbounds.size() > 1) extraTag += "-" + QString::number(i);
                extra["tag"] = extraTag;
                status->outbounds += extra;
                if (i == 0) outbound["detour"] = extraTag;
                auto extraServer = extra["server"].toString();
                if (!extraServer.isEmpty() && !IsIpAddress(extraServer)) {
                    status->domainListDNSDirect += "full:" + extraServer;
                }
            }

            if (isEndpoint) {
                status->endpoints += endpoint;
                pastIsEndpoint = true;
            } else {
                status->outbounds += outbound;
                pastIsEndpoint = false;
            }
            pastTag = tagOut;
            pastExternalStat = thisExternalStat;
            pastBean = ent->bean;
            index++;
        }

        return chainTagOut;
    }

    // SingBox

    // Build a typed sing-box 1.14 DNS server object from a user-configured
    // address string (DoH URL, tcp://, tls://, quic://, plain IP/host, or
    // "local"). `detour` is the outbound tag the server's own traffic goes
    // through, or empty for a direct dial. NOTE: never pass "direct" here —
    // sing-box 1.14 rejects detouring to a bare direct outbound at startup,
    // and omitting detour already means "dial directly".
    QJsonObject BuildDnsServer(const QString &tag, const QString &address, const QString &detour) {
        QJsonObject server;
        server["tag"] = tag;
        auto addr = address.trimmed();
        if (addr.isEmpty() || addr == "local") {
            server["type"] = "local";
            return server;
        }
        auto setDetour = [&]() {
            if (!detour.isEmpty()) server["detour"] = detour;
        };
        auto setDomainResolver = [&](const QString &host) {
            // Domain-addressed servers need a resolver that does not depend
            // on this server itself; dns-local (system DNS) always exists.
            if (!IsIpAddress(host)) server["domain_resolver"] = "dns-local";
        };
        if (addr.startsWith("https://") || addr.startsWith("http://")) {
            // Plain-HTTP DoH has no transport type in 1.14; treat it like
            // HTTPS (public DoH endpoints listed as http:// also serve TLS).
            QUrl url(addr);
            server["type"] = "https";
            server["server"] = url.host();
            if (url.port() > 0) server["server_port"] = url.port();
            if (!url.path().isEmpty()) server["path"] = url.path();
            setDomainResolver(url.host());
            setDetour();
            return server;
        }
        if (addr.startsWith("tcp://") || addr.startsWith("tls://") || addr.startsWith("quic://")) {
            QUrl url(addr);
            server["type"] = addr.startsWith("tcp://") ? "tcp" : addr.startsWith("tls://") ? "tls" : "quic";
            server["server"] = url.host();
            if (url.port() > 0) server["server_port"] = url.port();
            setDomainResolver(url.host());
            setDetour();
            return server;
        }
        // Plain host[:port] — UDP (legacy sing-box also defaulted bare
        // addresses to UDP).
        QString host = addr;
        int port = 0;
        if (host.startsWith('[')) {
            auto close = host.indexOf(']');
            if (close > 0) {
                auto after = host.mid(close + 1);
                host = host.mid(1, close - 1);
                if (after.startsWith(':')) port = after.mid(1).toInt();
            }
        } else if (host.count(':') == 1) {
            auto parts = host.split(':');
            bool ok = false;
            auto p = parts[1].toInt(&ok);
            if (ok && p > 0 && p < 65536) {
                host = parts[0];
                port = p;
            }
        }
        server["type"] = "udp";
        server["server"] = host;
        if (port > 0) server["server_port"] = port;
        setDomainResolver(host);
        setDetour();
        return server;
    }

    // Host -> Profile routing (Phase A): rows from
    // dataStore->routing->host_profile_routes, a JSON string of
    // [{"pattern": "facebook.com", "profile_id": 12}, ...], evaluated in
    // table order (first matching row wins). For each surviving row the
    // referenced profile is emitted as a `route-<id>` outbound — or an
    // endpoint with that tag when the profile maps to one
    // (OpenVPN/WireGuard) —
    // via the chain path (so external cores, mapping inbounds and
    // detours behave like the main chain) and a per-row rule pointing
    // at it is appended to status->routingRules — before the user
    // proxy/direct/block rules.
    // A chain target is emitted member by member as
    // `route-<chainId>-<memberId>` outbounds, and its rule points at the
    // chain head tag (the outermost member). Custom JSON rules still
    // come first (prepended at final assembly).
    // Domain patterns resolve via the main proxy (dns-remote), not the
    // route target. Malformed JSON is treated as empty; bad rows are
    // skipped, never a hard fail. Must be called after the direct/bypass/
    // block outbounds and before coreConfig.insert("outbounds", ...).
    // `make_rule` is passed in because it is a lambda local to
    // BuildConfigSingBox. Host routes are NOT gated on forTest, so the
    // feature can be exercised by test configs.
    void BuildHostProfileRoutes(const std::shared_ptr<BuildConfigStatus> &status, const QString &tagProxy,
                                const std::function<QList<QJsonObject>(const QStringList &, bool)> &make_rule) {
        auto doc = QJsonDocument::fromJson(dataStore->routing->host_profile_routes.toUtf8());
        if (!doc.isArray()) return; // malformed JSON: treat as empty
        QMap<int, QString> emitted; // profile id -> rule tag already emitted
        for (const auto &rowValue: doc.array()) {
            if (!rowValue.isObject()) continue;
            auto row = rowValue.toObject();
            auto pattern = row["pattern"].toString().trimmed();
            if (pattern.isEmpty()) continue;
            if (!row["profile_id"].isDouble()) continue; // missing/non-numeric profile_id
            auto profileId = row["profile_id"].toInt();

            QString tag;
            if (profileId == status->ent->id) {
                // Started profile: dedupe to the main outbound, no extra outbound.
                // (Also covers a started profile that IS a chain: the
                // whole chain is already built as the main chain.)
                tag = tagProxy;
            } else if (emitted.contains(profileId)) {
                tag = emitted[profileId];
            } else {
                auto ent = profileManager->GetProfile(profileId);
                if (ent == nullptr) continue; // deleted profile: skip row
                // BuildChainInternal overwrites result->outboundStat with
                // the route target's traffic data; save/restore so the
                // main profile's traffic stat stays correct. (A
                // single-profile call never touches ignoreConnTag, and
                // globalProfiles gaining the id is harmless.)
                auto savedOutboundStat = status->result->outboundStat;
                if (ent->type == "chain") {
                    // Chain route target: resolve the members the same
                    // way BuildChain does (the bean list is in-to-out,
                    // so it is reversed here), then emit every member
                    // under route-<chainId>-<memberId>. A deleted or
                    // missing member, an empty chain, or a chain-in-
                    // chain makes the row unusable: skip it, never a
                    // hard fail. No front-proxy is applied, same as
                    // single-profile targets. A chain that CONTAINS the
                    // started profile is built normally: its members
                    // get distinct route-<chainId>-<id> outbounds, so
                    // nothing collides with the main chain's tags.
                    auto *chainBean = ent->ChainBean();
                    if (chainBean == nullptr) {
                        status->result->outboundStat = savedOutboundStat;
                        continue;
                    }
                    auto list = chainBean->list;
                    if (list.isEmpty()) {
                        status->result->outboundStat = savedOutboundStat;
                        continue;
                    }
                    std::reverse(std::begin(list), std::end(list));
                    QList<std::shared_ptr<ProxyEntity>> members;
                    bool bad = false;
                    for (auto id: list) {
                        auto m = profileManager->GetProfile(id);
                        if (m == nullptr || m->type == "chain") { bad = true; break; }
                        members += m;
                    }
                    if (bad) {
                        status->result->outboundStat = savedOutboundStat;
                        continue;
                    }
                    auto prefix = "route-" + Int2String(profileId);
                    tag = BuildChainInternal(1, members, status, {}, prefix);
                    status->result->outboundStat = savedOutboundStat;
                    if (!status->result->error.isEmpty()) return;
                    if (tag.isEmpty()) continue; // nothing emitted: skip row
                } else {
                    tag = "route-" + Int2String(profileId);
                    BuildChainInternal(1, {ent}, status, tag);
                    status->result->outboundStat = savedOutboundStat;
                    if (!status->result->error.isEmpty()) return;
                }
                emitted[profileId] = tag;
            }

            // geoip: prefix, IP, or CIDR -> IP rule; anything else (bare
            // domain, geosite:/full:/domain:/keyword:/regexp:) is a domain
            // rule and passes through make_rule unchanged.
            bool isIP = pattern.startsWith("geoip:") || pattern.contains('/') ||
                        !QHostAddress(pattern).isNull();
            // DNS mirrors the DOMAIN_USER_RULE handling of proxy_domain:
            // domain patterns resolve via dns-remote (the MAIN proxy, not
            // the route target). Skipped for test configs: the dns-remote
            // server is not emitted when forTest, so a rule referencing it
            // would dangle.
            if (!isIP && dataStore->routing->dns_routing && !status->forTest) {
                status->domainListDNSRemote += pattern;
            }
            for (const auto &rule: make_rule({pattern}, isIP)) {
                auto r = rule;
                r["outbound"] = tag;
                status->routingRules += r;
            }
        }
    }

    void BuildConfigSingBox(const std::shared_ptr<BuildConfigStatus> &status) {
        // Log
        status->result->coreConfig["log"] = QJsonObject{{"level", dataStore->log_level}, {"timestamp", true}};

        // Inbounds

        // mixed-in
        if (IsValidPort(dataStore->inbound_socks_port) && !status->forTest) {
            QJsonObject inboundObj;
            inboundObj["tag"] = "mixed-in";
            inboundObj["type"] = "mixed";
            inboundObj["listen"] = dataStore->inbound_address;
            inboundObj["listen_port"] = dataStore->inbound_socks_port;
            if (dataStore->routing->sniffing_mode != SniffingMode::DISABLE) {
                // Sniffing moved to route rules below (legacy inbound sniff
                // fields were removed in 1.13); remember the inbound for
                // the sniff/resolve rules.
                status->sniffInbounds += "mixed-in";
            }
            if (dataStore->inbound_auth->NeedAuth()) {
                inboundObj["users"] = QJsonArray{
                    QJsonObject{
                        {"username", dataStore->inbound_auth->username},
                        {"password", dataStore->inbound_auth->password},
                    },
                };
            }
            // NOTE: legacy inbound sniff/domain_strategy fields were
            // removed in 1.13; sniffing is a route rule now (see below).
            status->inbounds += inboundObj;
        }

        // tun-in
        if (dataStore->vpn_internal_tun && dataStore->spmode_vpn && !status->forTest) {
            QJsonObject inboundObj;
            inboundObj["tag"] = "tun-in";
            inboundObj["type"] = "tun";
            inboundObj["interface_name"] = genTunName();
            inboundObj["auto_route"] = true;
            inboundObj["mtu"] = dataStore->vpn_mtu;
            inboundObj["stack"] = Preset::SingBox::VpnImplementation.value(dataStore->vpn_implementation);
            inboundObj["strict_route"] = dataStore->vpn_strict_route;
            // Merged address field (inet4/6_address removed in 1.12).
            // endpoint_independent_nat is dropped: it is silently ignored
            // in 1.14 and sing-tun already defaults to endpoint-independent
            // UDP NAT.
            QJsonArray tunAddress{"172.19.0.1/28"};
            if (dataStore->vpn_ipv6) tunAddress += "fdfe:dcba:9876::1/126";
            inboundObj["address"] = tunAddress;
            if (dataStore->routing->sniffing_mode != SniffingMode::DISABLE) {
                status->sniffInbounds += "tun-in";
            }
            status->inbounds += inboundObj;
        }

        // sing-box common rule object. Returns one rule per list, plus an
        // extra {ip_is_private: true} rule when the IP list contains
        // geoip:private (no geoip-private.srs exists upstream). geoip:/geosite:
        // items become rule_set references to local .srs files (sing-box
        // 1.12 removed geoip/geosite databases); referenced sets are recorded
        // in status->usedRuleSets for route.rule_set emission.
        // Defined up here (moved from below the user-rule block) so
        // BuildHostProfileRoutes can build its per-row rules before the
        // outbounds are snapshotted into coreConfig.
        auto make_rule = [&](const QStringList &list, bool isIP = false) {
            QList<QJsonObject> rules;
            QJsonObject rule;
            //
            QJsonArray ip_cidr;
            QJsonArray rule_set;
            bool hasPrivateIp = false;
            //
            QJsonArray domain_keyword;
            QJsonArray domain_subdomain;
            QJsonArray domain_regexp;
            QJsonArray domain_full;
            for (auto item: list) {
                if (isIP) {
                    if (item.startsWith("geoip:")) {
                        auto name = item.mid(6);
                        if (name == "private") {
                            hasPrivateIp = true;
                        } else {
                            auto tag = "geoip-" + name;
                            rule_set += tag;
                            if (!status->usedRuleSets.contains(tag)) status->usedRuleSets += tag;
                        }
                    } else {
                        ip_cidr += item;
                    }
                } else {
                    // https://www.v2fly.org/config/dns.html#dnsobject
                    if (item.startsWith("geosite:")) {
                        auto tag = "geosite-" + item.mid(8);
                        rule_set += tag;
                        if (!status->usedRuleSets.contains(tag)) status->usedRuleSets += tag;
                    } else if (item.startsWith("full:")) {
                        domain_full += item.replace("full:", "").toLower();
                    } else if (item.startsWith("domain:")) {
                        domain_subdomain += item.replace("domain:", "").toLower();
                    } else if (item.startsWith("regexp:")) {
                        domain_regexp += item.replace("regexp:", "").toLower();
                    } else if (item.startsWith("keyword:")) {
                        domain_keyword += item.replace("keyword:", "").toLower();
                    } else {
                        domain_subdomain += item.toLower();
                    }
                }
            }
            if (isIP) {
                if (!ip_cidr.isEmpty()) rule["ip_cidr"] = ip_cidr;
                if (!rule_set.isEmpty()) rule["rule_set"] = rule_set;
                if (!rule.isEmpty()) rules += rule;
                if (hasPrivateIp) rules += QJsonObject{{"ip_is_private", true}};
            } else {
                if (!domain_full.isEmpty()) rule["domain"] = domain_full;
                if (!domain_subdomain.isEmpty()) rule["domain_suffix"] = domain_subdomain; // v2ray Subdomain => sing-box suffix
                if (!domain_keyword.isEmpty()) rule["domain_keyword"] = domain_keyword;
                if (!domain_regexp.isEmpty()) rule["domain_regex"] = domain_regexp;
                if (!rule_set.isEmpty()) rule["rule_set"] = rule_set;
                if (!rule.isEmpty()) rules += rule;
            }
            return rules;
        };

        // Outbounds
        auto tagProxy = BuildChain(0, status);
        if (!status->result->error.isEmpty()) return;

        // direct & bypass & block
        // (the dns outbound was removed in 1.13; DNS is hijacked by a
        // route rule action now — see below. The block outbound is
        // deprecated but still parses in 1.14, so it stays for now.)
        status->outbounds += QJsonObject{
            {"type", "direct"},
            {"tag", "direct"},
        };
        status->outbounds += QJsonObject{
            {"type", "direct"},
            {"tag", "bypass"},
        };
        status->outbounds += QJsonObject{
            {"type", "block"},
            {"tag", "block"},
        };

        // Host -> Profile routing: emits route-<id> outbounds for the
        // referenced profiles and appends per-row rules ahead of the user
        // proxy/direct/block rules below (first-match-wins).
        BuildHostProfileRoutes(status, tagProxy, make_rule);
        if (!status->result->error.isEmpty()) return;

        // custom inbound
        if (!status->forTest) QJSONARRAY_ADD(status->inbounds, QString2QJsonObject(dataStore->custom_inbound)["inbounds"].toArray())

        status->result->coreConfig.insert("inbounds", status->inbounds);
        status->result->coreConfig.insert("outbounds", status->outbounds);
        // Endpoints share the tag namespace with outbounds (see
        // BuildConfigStatus); emit only when a profile mapped to one.
        if (!status->endpoints.isEmpty()) {
            status->result->coreConfig.insert("endpoints", status->endpoints);
        }

        // user rule
        if (!status->forTest) {
            DOMAIN_USER_RULE
            IP_USER_RULE
        }

        // final add DNS (sing-box 1.14 typed servers)
        QJsonObject dns;
        QJsonArray dnsServers;
        QJsonArray dnsRules;

        // Remote (through the proxy chain)
        if (!status->forTest)
            dnsServers += BuildDnsServer("dns-remote", dataStore->routing->remote_dns, tagProxy);

        // Direct (direct dial — no detour: detouring to a bare direct
        // outbound is rejected at startup in 1.14)
        auto directObj = BuildDnsServer("dns-direct", dataStore->routing->direct_dns, "");
        if (dataStore->routing->dns_final_out == "bypass") {
            dnsServers.prepend(directObj);
        } else {
            dnsServers.append(directObj);
        }

        // Fakedns
        if (dataStore->fake_dns && dataStore->vpn_internal_tun && dataStore->spmode_vpn && !status->forTest) {
            dnsServers += QJsonObject{
                {"tag", "dns-fake"},
                {"type", "fakeip"},
                {"inet4_range", "198.18.0.0/15"},
                {"inet6_range", "fc00::/18"},
            };
        }

        // Underlying 100% Working DNS (system resolver)
        dnsServers += BuildDnsServer("dns-local", BOX_UNDERLYING_DNS, "");

        // Per-server DNS strategies no longer exist in 1.14 (a `strategy`
        // on a DNS rule is legacy and hard-fails together with `query_type`
        // rules); use the single top-level strategy when the remote/direct
        // settings provide one, preferring remote.
        auto dnsStrategy = dataStore->routing->remote_dns_strategy;
        if (dnsStrategy.isEmpty()) dnsStrategy = dataStore->routing->direct_dns_strategy;
        if (!dnsStrategy.isEmpty()) dns["strategy"] = dnsStrategy;

        // sing-box dns rule object
        auto add_rule_dns = [&](const QStringList &list, const QString &server) {
            for (const auto &rule: make_rule(list, false)) {
                auto r = rule;
                r["server"] = server;
                dnsRules += r;
            }
        };
        add_rule_dns(status->domainListDNSRemote, "dns-remote");
        add_rule_dns(status->domainListDNSDirect, "dns-direct");

        // built-in rules: answer NIMLOC/SRV (query types 32/33, NOT
        // A/AAAA) and .lan queries with NOERROR instead of the removed
        // rcode://success server. Do NOT extend this to A/AAAA: that
        // blanks every fresh DNS lookup (empty NOERROR, first-match
        // wins) — see fix/dns-predefined-aaaa-rule.
        if (!status->forTest) {
            dnsRules += QJsonObject{
                {"query_type", QJsonArray{32, 33}},
                {"action", "predefined"},
                {"rcode", "NOERROR"},
            };
            dnsRules += QJsonObject{
                {"domain_suffix", QJsonArray{".lan"}},
                {"action", "predefined"},
                {"rcode", "NOERROR"},
            };
        }

        // fakedns rule
        if (dataStore->fake_dns && dataStore->vpn_internal_tun && dataStore->spmode_vpn && !status->forTest) {
            dnsRules += QJsonObject{
                {"inbound", "tun-in"},
                {"server", "dns-fake"},
            };
        }

        dns["servers"] = dnsServers;
        dns["rules"] = dnsRules;

        if (dataStore->routing->use_dns_object) {
            dns = QString2QJsonObject(dataStore->routing->dns_object);
        }
        status->result->coreConfig.insert("dns", dns);

        // Routing

        // dns hijack (the dns outbound was removed in 1.13)
        if (!status->forTest) {
            status->routingRules += QJsonObject{
                {"protocol", "dns"},
                {"action", "hijack-dns"},
            };
        }

        // sing-box routing rule object
        auto add_rule_route = [&](const QStringList &list, bool isIP, const QString &out) {
            for (const auto &rule: make_rule(list, isIP)) {
                auto r = rule;
                r["outbound"] = out;
                status->routingRules += r;
            }
        };

        // final add user rule
        add_rule_route(status->domainListBlock, false, "block");
        add_rule_route(status->domainListRemote, false, tagProxy);
        add_rule_route(status->domainListDirect, false, "bypass");
        add_rule_route(status->ipListBlock, true, "block");
        add_rule_route(status->ipListRemote, true, tagProxy);
        add_rule_route(status->ipListDirect, true, "bypass");

        // built-in rules
        status->routingRules += QJsonObject{
            {"network", "udp"},
            {"port", QJsonArray{135, 137, 138, 139, 5353}},
            {"outbound", "block"},
        };
        status->routingRules += QJsonObject{
            {"ip_cidr", QJsonArray{"224.0.0.0/3", "ff00::/8"}},
            {"outbound", "block"},
        };
        status->routingRules += QJsonObject{
            {"source_ip_cidr", QJsonArray{"224.0.0.0/3", "ff00::/8"}},
            {"outbound", "block"},
        };

        // tun user rule
        if (dataStore->vpn_internal_tun && dataStore->spmode_vpn && !status->forTest) {
            auto match_out = dataStore->vpn_rule_white ? "proxy" : "bypass";

            QString process_name_rule = dataStore->vpn_rule_process.trimmed();
            if (!process_name_rule.isEmpty()) {
                auto arr = SplitLinesSkipSharp(process_name_rule);
                QJsonObject rule{{"outbound", match_out},
                                 {"process_name", QList2QJsonArray(arr)}};
                status->routingRules += rule;
            }

            QString cidr_rule = dataStore->vpn_rule_cidr.trimmed();
            if (!cidr_rule.isEmpty()) {
                auto arr = SplitLinesSkipSharp(cidr_rule);
                QJsonObject rule{{"outbound", match_out},
                                 {"ip_cidr", QList2QJsonArray(arr)}};
                status->routingRules += rule;
            }

            auto autoBypassExternalProcessPaths = getAutoBypassExternalProcessPaths(status->result);
            if (!autoBypassExternalProcessPaths.isEmpty()) {
                QJsonObject rule{{"outbound", "bypass"},
                                 {"process_name", QList2QJsonArray(autoBypassExternalProcessPaths)}};
                status->routingRules += rule;
            }
        }

        // Rule-sets for the geoip:/geosite: items translated by make_rule
        // (local .srs files shipped with the app; geoip/geosite databases
        // were removed in 1.12). A referenced set without a file is a hard
        // error, like the old missing geoip.db check.
        QJsonArray ruleSetArr;
        for (const auto &tag: status->usedRuleSets) {
            auto path = FindCoreAsset(tag + ".srs");
            if (path.isEmpty()) {
                status->result->error = tag + ".srs not found";
                return;
            }
            ruleSetArr += QJsonObject{
                {"type", "local"},
                {"tag", tag},
                {"format", "binary"},
                {"path", path},
            };
        }

        // final add routing rule
        auto routingRules = QString2QJsonObject(dataStore->routing->custom)["rules"].toArray();
        if (status->forTest) routingRules = {};
        if (!status->forTest) QJSONARRAY_ADD(routingRules, QString2QJsonObject(dataStore->custom_route_global)["rules"].toArray())
        QJSONARRAY_ADD(routingRules, status->routingRules)
        // Sniff/resolve first overall: they must run before any
        // domain-matching rule (custom rules included) to be useful.
        // This replaces the removed inbound sniff/domain_strategy fields.
        // NOTE: sniff_override_destination (FOR_DESTINATION) has no
        // equivalent in the 1.14 rule actions — sniffing is routing-only
        // now; the destination is no longer overridden with the sniffed
        // domain.
        if (!status->sniffInbounds.isEmpty()) {
            QJsonArray headRules;
            auto domainStrategy = dataStore->routing->domain_strategy;
            if (!domainStrategy.isEmpty() && domainStrategy != "AsIs") {
                headRules += QJsonObject{
                    {"inbound", QList2QJsonArray(status->sniffInbounds)},
                    {"action", "resolve"},
                    {"strategy", domainStrategy},
                };
            }
            headRules += QJsonObject{
                {"inbound", QList2QJsonArray(status->sniffInbounds)},
                {"action", "sniff"},
            };
            QJsonArray newRules = headRules;
            QJSONARRAY_ADD(newRules, routingRules)
            routingRules = newRules;
        }
        auto routeObj = QJsonObject{
            {"rules", routingRules},
            {"auto_detect_interface", dataStore->spmode_vpn}, // TODO force enable?
        };
        if (!ruleSetArr.isEmpty()) routeObj["rule_set"] = ruleSetArr;
        // Replaces the removed {outbound:"any"} DNS rule: outbound server
        // addresses are resolved through dns-direct (not the proxied
        // remote DNS). Skipped for custom DNS objects, which may not
        // define a dns-direct server.
        if (!status->forTest && !dataStore->routing->use_dns_object) {
            routeObj["default_domain_resolver"] = QJsonObject{{"server", "dns-direct"}};
        }
        if (!status->forTest) routeObj["final"] = dataStore->routing->def_outbound;
        if (status->forExport) {
            routeObj.remove("rule_set");
            routeObj.remove("auto_detect_interface");
        }
        status->result->coreConfig.insert("route", routeObj);

        // experimental
        QJsonObject experimentalObj;

        if (!status->forTest && dataStore->core_box_clash_api > 0) {
            QJsonObject clash_api = {
                {"external_controller", "127.0.0.1:" + Int2String(dataStore->core_box_clash_api)},
                {"secret", dataStore->core_box_clash_api_secret},
                {"external_ui", "dashboard"},
            };
            experimentalObj["clash_api"] = clash_api;
        }

        if (!experimentalObj.isEmpty()) status->result->coreConfig.insert("experimental", experimentalObj);
    }

    QString WriteVPNSingBoxConfig() {
        // tun user rule
        auto match_out = dataStore->vpn_rule_white ? "wasla-socks" : "direct";
        auto no_match_out = dataStore->vpn_rule_white ? "direct" : "wasla-socks";

        QString process_name_rule = dataStore->vpn_rule_process.trimmed();
        if (!process_name_rule.isEmpty()) {
            auto arr = SplitLinesSkipSharp(process_name_rule);
            QJsonObject rule{{"outbound", match_out},
                             {"process_name", QList2QJsonArray(arr)}};
            process_name_rule = "," + QJsonObject2QString(rule, false);
        }

        QString cidr_rule = dataStore->vpn_rule_cidr.trimmed();
        if (!cidr_rule.isEmpty()) {
            auto arr = SplitLinesSkipSharp(cidr_rule);
            QJsonObject rule{{"outbound", match_out},
                             {"ip_cidr", QList2QJsonArray(arr)}};
            cidr_rule = "," + QJsonObject2QString(rule, false);
        }

        // TODO bypass ext core process path?

        // auth
        QString socks_user_pass;
        if (dataStore->inbound_auth->NeedAuth()) {
            socks_user_pass = R"( "username": "%1", "password": "%2", )";
            socks_user_pass = socks_user_pass.arg(dataStore->inbound_auth->username, dataStore->inbound_auth->password);
        }
        // gen config
        auto configFn = ":/wasla/vpn/sing-box-vpn.json";
        if (QFile::exists("vpn/sing-box-vpn.json")) configFn = "vpn/sing-box-vpn.json";
        auto config = ReadFileText(configFn)
                          .replace("//%IPV6_ADDRESS%", dataStore->vpn_ipv6 ? R"(, "fdfe:dcba:9876::1/126")" : "")
                          .replace("%DNS_DIRECT_SERVER%", QJsonObject2QString(BuildDnsServer("dns-direct", BOX_UNDERLYING_DNS, ""), false))
                          .replace("//%SOCKS_USER_PASS%", socks_user_pass)
                          .replace("//%PROCESS_NAME_RULE%", process_name_rule)
                          .replace("//%CIDR_RULE%", cidr_rule)
                          .replace("%MTU%", Int2String(dataStore->vpn_mtu))
                          .replace("%STACK%", Preset::SingBox::VpnImplementation.value(dataStore->vpn_implementation))
                          .replace("%TUN_NAME%", genTunName())
                          .replace("%STRICT_ROUTE%", dataStore->vpn_strict_route ? "true" : "false")
                          .replace("%FINAL_OUT%", no_match_out)
                          .replace("%DNS_ADDRESS%", BOX_UNDERLYING_DNS)
                          .replace("%FAKE_DNS_INBOUND%", dataStore->fake_dns ? "tun-in" : "empty")
                          .replace("%PORT%", Int2String(dataStore->inbound_socks_port));
        // write config
        QFile file;
        file.setFileName(QFileInfo(configFn).fileName());
        file.open(QIODevice::ReadWrite | QIODevice::Truncate);
        file.write(config.toUtf8());
        file.close();
        return QFileInfo(file).absoluteFilePath();
    }

    QString WriteVPNLinuxScript(const QString &configPath) {
#ifdef Q_OS_WIN
        return {};
#endif
        // gen script
        auto scriptFn = ":/wasla/vpn/vpn-run-root.sh";
        if (QFile::exists("vpn/vpn-run-root.sh")) scriptFn = "vpn/vpn-run-root.sh";
        auto script = ReadFileText(scriptFn)
                          .replace("./wasla_core", QApplication::applicationDirPath() + "/wasla_core")
                          .replace("$CONFIG_PATH", configPath);
        // write script
        QFile file2;
        file2.setFileName(QFileInfo(scriptFn).fileName());
        file2.open(QIODevice::ReadWrite | QIODevice::Truncate);
        file2.write(script.toUtf8());
        file2.close();
        return QFileInfo(file2).absoluteFilePath();
    }

} // namespace WaslaGui
