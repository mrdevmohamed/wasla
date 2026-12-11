#include "db/ProxyEntity.hpp"
#include "fmt/includes.h"

#include <QByteArray>
#include <QRegularExpression>

namespace WaslaGui_fmt {
    void V2rayStreamSettings::BuildStreamSettingsSingBox(QJsonObject *outbound) {
        // https://sing-box.sagernet.org/configuration/shared/v2ray-transport

        if (network != "tcp") {
            QJsonObject transport{{"type", network}};
            if (network == "ws") {
                if (!host.isEmpty()) transport["headers"] = QJsonObject{{"Host", host}};
                // ws path & ed
                auto pathWithoutEd = SubStrBefore(path, "?ed=");
                if (!pathWithoutEd.isEmpty()) transport["path"] = pathWithoutEd;
                if (pathWithoutEd != path) {
                    auto ed = SubStrAfter(path, "?ed=").toInt();
                    if (ed > 0) {
                        transport["max_early_data"] = ed;
                        transport["early_data_header_name"] = "Sec-WebSocket-Protocol";
                    }
                }
                if (ws_early_data_length > 0) {
                    transport["max_early_data"] = ws_early_data_length;
                    transport["early_data_header_name"] = ws_early_data_name;
                }
            } else if (network == "http") {
                if (!path.isEmpty()) transport["path"] = path;
                if (!host.isEmpty()) transport["host"] = QList2QJsonArray(host.split(","));
            } else if (network == "grpc") {
                if (!path.isEmpty()) transport["service_name"] = path;
            } else if (network == "httpupgrade") {
                if (!path.isEmpty()) transport["path"] = path;
                if (!host.isEmpty()) transport["host"] = host;
            }
            outbound->insert("transport", transport);
        } else if (header_type == "http") {
            // TCP + headerType
            QJsonObject transport{
                {"type", "http"},
                {"method", "GET"},
                {"path", path},
                {"headers", QJsonObject{{"Host", QList2QJsonArray(host.split(","))}}},
            };
            outbound->insert("transport", transport);
        }

        // 对应字段 tls
        if (security == "tls") {
            QJsonObject tls{{"enabled", true}};
            if (allow_insecure || WaslaGui::dataStore->skip_cert) tls["insecure"] = true;
            if (!sni.trimmed().isEmpty()) tls["server_name"] = sni;
            if (!certificate.trimmed().isEmpty()) {
                tls["certificate"] = certificate.trimmed();
            }
            if (!alpn.trimmed().isEmpty()) {
                tls["alpn"] = QList2QJsonArray(alpn.split(","));
            }
            QString fp = utlsFingerprint;
            if (!reality_pbk.trimmed().isEmpty()) {
                tls["reality"] = QJsonObject{
                    {"enabled", true},
                    {"public_key", reality_pbk},
                    {"short_id", reality_sid.split(",")[0]},
                };
                if (fp.isEmpty()) fp = "random";
            }
            if (!fp.isEmpty()) {
                tls["utls"] = QJsonObject{
                    {"enabled", true},
                    {"fingerprint", fp},
                };
            }
            outbound->insert("tls", tls);
        }

        if (outbound->value("type").toString() == "vmess" || outbound->value("type").toString() == "vless") {
            outbound->insert("packet_encoding", packet_encoding);
        }
    }

    CoreObjOutboundBuildResult SocksHttpBean::BuildCoreObjSingBox() {
        CoreObjOutboundBuildResult result;

        QJsonObject outbound;
        outbound["type"] = socks_http_type == type_HTTP ? "http" : "socks";
        if (socks_http_type == type_Socks4) outbound["version"] = "4";
        outbound["server"] = serverAddress;
        outbound["server_port"] = serverPort;

        if (!username.isEmpty() && !password.isEmpty()) {
            outbound["username"] = username;
            outbound["password"] = password;
        }

        stream->BuildStreamSettingsSingBox(&outbound);
        result.outbound = outbound;
        return result;
    }

    CoreObjOutboundBuildResult ShadowSocksBean::BuildCoreObjSingBox() {
        CoreObjOutboundBuildResult result;

        QJsonObject outbound{{"type", "shadowsocks"}};
        outbound["server"] = serverAddress;
        outbound["server_port"] = serverPort;
        outbound["method"] = method;
        outbound["password"] = password;

        if (uot != 0) {
            QJsonObject udp_over_tcp{
                {"enabled", true},
                {"version", uot},
            };
            outbound["udp_over_tcp"] = udp_over_tcp;
        } else {
            outbound["udp_over_tcp"] = false;
        }

        if (!plugin.trimmed().isEmpty()) {
            outbound["plugin"] = SubStrBefore(plugin, ";");
            outbound["plugin_opts"] = SubStrAfter(plugin, ";");
        }

        stream->BuildStreamSettingsSingBox(&outbound);
        result.outbound = outbound;
        return result;
    }

    CoreObjOutboundBuildResult VMessBean::BuildCoreObjSingBox() {
        CoreObjOutboundBuildResult result;

        QJsonObject outbound{
            {"type", "vmess"},
            {"server", serverAddress},
            {"server_port", serverPort},
            {"uuid", uuid.trimmed()},
            {"alter_id", aid},
            {"security", security},
        };

        stream->BuildStreamSettingsSingBox(&outbound);
        result.outbound = outbound;
        return result;
    }

    CoreObjOutboundBuildResult TrojanVLESSBean::BuildCoreObjSingBox() {
        CoreObjOutboundBuildResult result;

        QJsonObject outbound{
            {"type", proxy_type == proxy_VLESS ? "vless" : "trojan"},
            {"server", serverAddress},
            {"server_port", serverPort},
        };

        QJsonObject settings;
        if (proxy_type == proxy_VLESS) {
            if (flow.right(7) == "-udp443") {
                // 检查末尾是否包含"-udp443"，如果是，则删去
                flow.chop(7);
            } else if (flow == "none") {
                // 不使用 flow
                flow = "";
            }
            outbound["uuid"] = password.trimmed();
            outbound["flow"] = flow;
        } else {
            outbound["password"] = password;
        }

        stream->BuildStreamSettingsSingBox(&outbound);
        result.outbound = outbound;
        return result;
    }

    CoreObjOutboundBuildResult QUICBean::BuildCoreObjSingBox() {
        CoreObjOutboundBuildResult result;

        QJsonObject coreTlsObj{
            {"enabled", true},
            {"disable_sni", disableSni},
            {"insecure", allowInsecure},
            {"certificate", caText.trimmed()},
            {"server_name", sni},
        };
        if (!alpn.trimmed().isEmpty()) coreTlsObj["alpn"] = QList2QJsonArray(alpn.split(","));
        if (proxy_type == proxy_Hysteria2) coreTlsObj["alpn"] = "h3";

        QJsonObject outbound{
            {"server", serverAddress},
            {"server_port", serverPort},
            {"tls", coreTlsObj},
        };

        if (proxy_type == proxy_Hysteria2) {
            outbound["type"] = "hysteria2";
            outbound["password"] = password;
            outbound["up_mbps"] = uploadMbps;
            outbound["down_mbps"] = downloadMbps;

            if (!hopPort.trimmed().isEmpty()) {
                // hop_ports was a MatsuriDayo fork field; upstream 1.14
                // uses server_ports (list of "start:end" ranges) and a
                // string hop_interval ("10s", not a number).
                QJsonArray serverPorts;
                for (const auto &part: hopPort.split(",")) {
                    auto p = part.trimmed();
                    if (p.isEmpty()) continue;
                    serverPorts += p.replace("-", ":");
                }
                outbound["server_ports"] = serverPorts;
                outbound["hop_interval"] = QString::number(hopInterval) + "s";
            }
            if (!obfsPassword.isEmpty()) {
                outbound["obfs"] = QJsonObject{
                    {"type", "salamander"},
                    {"password", obfsPassword},
                };
            }
        } else if (proxy_type == proxy_TUIC) {
            outbound["type"] = "tuic";
            outbound["uuid"] = uuid;
            outbound["password"] = password;
            outbound["congestion_control"] = congestionControl;
            if (uos) {
                outbound["udp_over_stream"] = true;
            } else {
                outbound["udp_relay_mode"] = udpRelayMode;
            }
            outbound["zero_rtt_handshake"] = zeroRttHandshake;
            if (!heartbeat.trimmed().isEmpty()) outbound["heartbeat"] = heartbeat;
        }

        result.outbound = outbound;
        return result;
    }

    CoreObjOutboundBuildResult CustomBean::BuildCoreObjSingBox() {
        CoreObjOutboundBuildResult result;

        if (core == "internal") {
            result.outbound = QString2QJsonObject(config_simple);
        }

        return result;
    }

    CoreObjOutboundBuildResult SSHBean::BuildCoreObjSingBox() {
        CoreObjOutboundBuildResult result;

        // Stock sing-box ssh outbound (option/ssh.go): raw TCP dial only,
        // no transport/TLS support. Only non-empty fields are emitted.
        QJsonObject outbound{
            {"type", "ssh"},
            {"server", serverAddress},
            {"server_port", serverPort},
            {"user", user},
        };

        if (!password.isEmpty()) outbound["password"] = password;
        if (!private_key.isEmpty()) outbound["private_key"] = QJsonArray{private_key};
        if (!private_key_path.isEmpty()) outbound["private_key_path"] = private_key_path;
        if (!private_key_passphrase.isEmpty()) outbound["private_key_passphrase"] = private_key_passphrase;
        if (!host_key.isEmpty()) outbound["host_key"] = QJsonArray{host_key};
        if (!client_version.isEmpty()) outbound["client_version"] = client_version;

        // Phase 2b: the custom `ssh` outbound (sshx) accepts a
        // `transport` object. Direct ("" or "direct") emits nothing,
        // so the outbound stays exactly the stock sing-box shape.
        if (transport_type == "tls") {
            QJsonObject transport{{"type", "tls"}};
            if (!transport_sni.trimmed().isEmpty()) transport["sni"] = transport_sni.trimmed();
            if (transport_insecure) transport["insecure"] = true;
            if (!transport_alpn.trimmed().isEmpty()) {
                QJsonArray alpnArr;
                for (const auto &a : transport_alpn.split(",")) {
                    if (!a.trimmed().isEmpty()) alpnArr.append(a.trimmed());
                }
                if (!alpnArr.isEmpty()) transport["alpn"] = alpnArr;
            }
            if (!transport_utls_fingerprint.isEmpty()) {
                transport["utls_fingerprint"] = transport_utls_fingerprint;
            }
            outbound["transport"] = transport;
        }

        // Phase 2c: custom payload. The outbound's own
        // server/server_port stay the FRONT proxy (the profile
        // Address/Port — the TCP dial target); the real sshd lives in
        // the transport object (ssh_host/ssh_port) for payload
        // substitution and the SSH host-verification name. An empty
        // ssh_host means the front host, port 22 — the core resolves
        // those defaults. check_response is emitted only when off:
        // the core defaults it to on.
        if (transport_type == "payload") {
            if (transport_payload.trimmed().isEmpty()) {
                result.error = QObject::tr("Custom payload is empty");
                return result;
            }
            QJsonObject transport{{"type", "payload"}, {"payload", transport_payload}};
            if (!transport_ssh_host.trimmed().isEmpty()) transport["ssh_host"] = transport_ssh_host.trimmed();
            if (transport_ssh_port > 0 && transport_ssh_port != 22) transport["ssh_port"] = transport_ssh_port;
            if (!transport_check_response) transport["check_response"] = false;
            outbound["transport"] = transport;
        }

        // Phase 2e: Payload + SSL. Composition of 2b + 2c, no new
        // dialer code and no new bean fields: the transport object
        // is the union of the tls and payload emissions — TLS wrap
        // first (sni/insecure/alpn/utls), then the payload write
        // inside the TLS stream (payload + ssh_host/ssh_port +
        // check_response). The outbound's own server/server_port
        // stay the FRONT (the TLS terminator — the profile
        // Address/Port); the real sshd lives in the transport
        // object, same as payload. An empty payload is an error,
        // same as payload mode.
        if (transport_type == "tls+payload") {
            if (transport_payload.trimmed().isEmpty()) {
                result.error = QObject::tr("Custom payload is empty");
                return result;
            }
            QJsonObject transport{{"type", "tls+payload"}, {"payload", transport_payload}};
            if (!transport_sni.trimmed().isEmpty()) transport["sni"] = transport_sni.trimmed();
            if (transport_insecure) transport["insecure"] = true;
            if (!transport_alpn.trimmed().isEmpty()) {
                QJsonArray alpnArr;
                for (const auto &a : transport_alpn.split(",")) {
                    if (!a.trimmed().isEmpty()) alpnArr.append(a.trimmed());
                }
                if (!alpnArr.isEmpty()) transport["alpn"] = alpnArr;
            }
            if (!transport_utls_fingerprint.isEmpty()) {
                transport["utls_fingerprint"] = transport_utls_fingerprint;
            }
            if (!transport_ssh_host.trimmed().isEmpty()) transport["ssh_host"] = transport_ssh_host.trimmed();
            if (transport_ssh_port > 0 && transport_ssh_port != 22) transport["ssh_port"] = transport_ssh_port;
            if (!transport_check_response) transport["check_response"] = false;
            outbound["transport"] = transport;
        }

        // Phase 2d: WebSocket. The outbound's own
        // server/server_port stay the FRONT WS endpoint (the profile
        // Address/Port — the TCP dial target); the real sshd lives
        // in the transport object (ssh_host/ssh_port) when it
        // differs from the front, same as payload. An empty ws_path
        // means "/" and an empty ws_host means the front host — the
        // core resolves those defaults. Extra headers are one
        // "Name: value" line each; for wss the 2b TLS fields apply
        // on top of the WS upgrade.
        if (transport_type == "ws" || transport_type == "wss") {
            QJsonObject transport{{"type", transport_type}};
            if (!transport_ws_path.trimmed().isEmpty()) transport["ws_path"] = transport_ws_path.trimmed();
            if (!transport_ws_host.trimmed().isEmpty()) transport["ws_host"] = transport_ws_host.trimmed();
            QJsonObject wsHeaders;
            for (const auto &line : transport_ws_headers.split("\n")) {
                auto sep = line.indexOf(':');
                if (sep <= 0) continue;
                auto name = line.left(sep).trimmed();
                auto value = line.mid(sep + 1).trimmed();
                if (!name.isEmpty() && !value.isEmpty()) wsHeaders[name] = value;
            }
            if (!wsHeaders.isEmpty()) transport["ws_headers"] = wsHeaders;
            if (!transport_ssh_host.trimmed().isEmpty()) transport["ssh_host"] = transport_ssh_host.trimmed();
            if (transport_ssh_port > 0 && transport_ssh_port != 22) transport["ssh_port"] = transport_ssh_port;
            if (transport_type == "wss") {
                if (!transport_sni.trimmed().isEmpty()) transport["sni"] = transport_sni.trimmed();
                if (transport_insecure) transport["insecure"] = true;
                if (!transport_alpn.trimmed().isEmpty()) {
                    QJsonArray alpnArr;
                    for (const auto &a : transport_alpn.split(",")) {
                        if (!a.trimmed().isEmpty()) alpnArr.append(a.trimmed());
                    }
                    if (!alpnArr.isEmpty()) transport["alpn"] = alpnArr;
                }
                if (!transport_utls_fingerprint.isEmpty()) {
                    transport["utls_fingerprint"] = transport_utls_fingerprint;
                }
            }
            outbound["transport"] = transport;
        }

        // Phase 2a: HTTP proxy (CONNECT) via detour. No `transport`
        // object and no core change: the stock sing-box `http`
        // outbound (option/simple.go: DialerOptions + ServerOptions +
        // username/password) is emitted as an extra outbound;
        // ConfigBuilder tags it and sets `detour` on this ssh
        // outbound, so the SSH dial CONNECTs through the proxy.
        // The ssh outbound's own server/server_port stay the sshd
        // address — the proxy only forwards to it.
        if (transport_type == "http") {
            auto proxyServer = transport_proxy_server.trimmed();
            if (proxyServer.isEmpty()) {
                result.error = QObject::tr("HTTP proxy server is empty");
                return result;
            }
            if (transport_proxy_port < 1 || transport_proxy_port > 65535) {
                result.error = QObject::tr("HTTP proxy port is invalid");
                return result;
            }
            QJsonObject proxy{
                {"type", "http"},
                {"server", proxyServer},
                {"server_port", transport_proxy_port},
            };
            if (!transport_proxy_user.isEmpty()) proxy["username"] = transport_proxy_user;
            if (!transport_proxy_password.isEmpty()) proxy["password"] = transport_proxy_password;
            result.extra_outbounds.append(proxy);
        }

        result.outbound = outbound;
        return result;
    }

    CoreObjOutboundBuildResult OpenVPNBean::BuildCoreObjSingBox() {
        CoreObjOutboundBuildResult result;

        // TLS-only v1 (see OpenVPNBean.hpp). sing-box option/openvpn.go
        // + protocol/openvpn/client.go: in TLS mode `tls` is required,
        // `cipher` and top-level `key_direction` are REJECTED (use
        // data_ciphers / data_ciphers_fallback and
        // tls.control_wrap.direction), and `tls.certificate` is the CA.
        // Only non-empty fields are emitted, like the SSH mapping.
        if (!mode.isEmpty() && mode != "tls") {
            result.error = QObject::tr("Only TLS mode is supported for OpenVPN in this version");
            return result;
        }
        if (serverAddress.trimmed().isEmpty()) {
            result.error = QObject::tr("OpenVPN server address is empty");
            return result;
        }
        if (serverPort < 1 || serverPort > 65535) {
            result.error = QObject::tr("OpenVPN server port is invalid");
            return result;
        }
        auto net = network.trimmed().isEmpty() ? QString("udp") : network.trimmed();
        if (!QStringList{"udp", "udp4", "udp6", "tcp", "tcp4", "tcp6"}.contains(net)) {
            result.error = QObject::tr("OpenVPN network is invalid");
            return result;
        }
        if (!tls_wrap_type.isEmpty() &&
            !QStringList{"tls_auth", "tls_crypt", "tls_crypt_v2"}.contains(tls_wrap_type)) {
            result.error = QObject::tr("OpenVPN TLS wrap type is invalid");
            return result;
        }

        QJsonObject tls;
        if (!tls_server_name.trimmed().isEmpty()) tls["server_name"] = tls_server_name.trimmed();
        // Inline content wins over the path: sing-box rejects a
        // material with BOTH set (sing-openvpn Material.Validate:
        // "material path and content are both set"), so emit exactly
        // one of each pair. Same rule as the importer (blocks win).
        if (!ca_text.trimmed().isEmpty()) {
            tls["certificate"] = QJsonArray{ca_text.trimmed()};
        } else if (!ca_path.trimmed().isEmpty()) {
            tls["certificate_path"] = ca_path.trimmed();
        }
        if (!cert_text.trimmed().isEmpty()) {
            tls["client_certificate"] = QJsonArray{cert_text.trimmed()};
        } else if (!cert_path.trimmed().isEmpty()) {
            tls["client_certificate_path"] = cert_path.trimmed();
        }
        if (!key_text.trimmed().isEmpty()) {
            tls["client_key"] = QJsonArray{key_text.trimmed()};
        } else if (!key_path.trimmed().isEmpty()) {
            tls["client_key_path"] = key_path.trimmed();
        }
        if (!tls_remote_cert.trimmed().isEmpty()) tls["remote_certificate_tls"] = tls_remote_cert.trimmed();
        if (!tls_remote_cert_eku.trimmed().isEmpty()) tls["remote_certificate_eku"] = tls_remote_cert_eku.trimmed();
        if (!tls_wrap_type.isEmpty()) {
            // sing-box requires the wrap key (requiredMaterialSource);
            // direction is tls-auth only and rejected for tls-crypt.
            if (tls_wrap_key.trimmed().isEmpty() && tls_wrap_key_path.trimmed().isEmpty()) {
                result.error = QObject::tr("OpenVPN TLS control-wrap key is empty");
                return result;
            }
            QJsonObject wrap{{"type", tls_wrap_type}};
            if (!tls_wrap_key.trimmed().isEmpty()) {
                wrap["key"] = QJsonArray{tls_wrap_key.trimmed()};
            } else if (!tls_wrap_key_path.trimmed().isEmpty()) {
                wrap["key_path"] = tls_wrap_key_path.trimmed();
            }
            if (tls_wrap_type == "tls_auth" && !tls_wrap_direction.trimmed().isEmpty()) {
                wrap["direction"] = tls_wrap_direction.trimmed();
            }
            tls["control_wrap"] = wrap;
        }

        QJsonObject endpoint{
            {"type", "openvpn-client"},
            {"mode", "tls"},
            {"network", net},
        };

        // servers[] (never the conflicting top-level `server`):
        // primary remote first, then extra_remotes lines. A per-server
        // network is emitted only when it differs from the top-level
        // network (the default for remotes without their own).
        QJsonArray servers;
        auto addServer = [&](const QString &host, int port, const QString &proto) {
            if (host.trimmed().isEmpty()) return;
            QJsonObject s{
                {"server", host.trimmed()},
                {"server_port", port},
            };
            if (!proto.isEmpty() && proto != net) s["network"] = proto;
            servers += s;
        };
        addServer(serverAddress, serverPort, "");
        for (const auto &line: extra_remotes.split("\n")) {
            auto parts = line.split(QRegularExpression("\\s+"), Qt::SkipEmptyParts);
            if (parts.isEmpty()) continue;
            auto port = parts.size() > 1 ? parts[1].toInt() : 1194;
            if (port < 1 || port > 65535) port = 1194;
            addServer(parts[0], port, parts.size() > 2 ? parts[2] : "");
        }
        endpoint["servers"] = servers;

        if (remote_random) endpoint["remote_random"] = true;
        if (!username.isEmpty()) endpoint["username"] = username;
        if (!password.isEmpty()) endpoint["password"] = password;

        endpoint["tls"] = tls;

        // data_ciphers is a comma-separated list on the bean.
        if (!data_ciphers.trimmed().isEmpty()) {
            QJsonArray ciphers;
            for (const auto &c: data_ciphers.split(",")) {
                if (!c.trimmed().isEmpty()) ciphers += c.trimmed();
            }
            if (!ciphers.isEmpty()) endpoint["data_ciphers"] = ciphers;
        }
        if (!data_ciphers_fallback.trimmed().isEmpty()) {
            endpoint["data_ciphers_fallback"] = data_ciphers_fallback.trimmed();
        }
        // NOTE: no `cipher` here — sing-box rejects it in TLS mode.
        if (!auth.trimmed().isEmpty()) endpoint["auth"] = auth.trimmed();
        if (mtu > 0) endpoint["mtu"] = mtu;
        if (mss_fix > 0) endpoint["mss_fix"] = mss_fix;
        if (fragment > 0) endpoint["fragment"] = fragment;
        if (!compression.trimmed().isEmpty()) endpoint["compression"] = compression.trimmed();
        if (!compression_lzo.trimmed().isEmpty()) endpoint["compression_lzo"] = compression_lzo.trimmed();
        if (!topology.trimmed().isEmpty()) endpoint["topology"] = topology.trimmed();
        if (route_no_pull) endpoint["route_no_pull"] = true;
        if (redirect_gateway) {
            endpoint["redirect_gateway"] = true;
            if (!redirect_gateway_flags.trimmed().isEmpty()) {
                QJsonArray flags;
                for (const auto &f: redirect_gateway_flags.split(",")) {
                    if (!f.trimmed().isEmpty()) flags += f.trimmed();
                }
                if (!flags.isEmpty()) endpoint["redirect_gateway_flags"] = flags;
            }
        }
        if (redirect_private) endpoint["redirect_private"] = true;
        if (block_ipv6) endpoint["block_ipv6"] = true;
        if (route_metric != 0) endpoint["route_metric"] = route_metric;
        if (explicit_exit_notify > 0) endpoint["explicit_exit_notify"] = explicit_exit_notify;

        // Slow servers (e.g. a public VPNGate server reached through a
        // VLESS detour, where the handshake runs TCP-inside-TCP) can
        // need longer than sing-box's 60s default handshake deadline
        // (sing-openvpn tlsHandshakeTotalDuration; the session deadline
        // is handshakeWindow, client_session_tls.go:241). Give every
        // attempt 120s before the supervisor kills and retries it.
        // badoption.Duration parses a string ("120s"), same shape as
        // hop_interval above — a bare number is rejected.
        endpoint["handshake_window"] = "120s";

        result.endpoint = endpoint;
        return result;
    }

    CoreObjOutboundBuildResult WireGuardBean::BuildCoreObjSingBox() {
        CoreObjOutboundBuildResult result;

        // sing-box option/wireguard.go (WireGuardEndpointOptions):
        // `address` (interface prefixes), `private_key`, `peers[]`
        // (address, port, public_key, pre_shared_key, allowed_ips,
        // persistent_keepalive_interval, reserved), plus the embedded
        // DialerOptions (detour). `system: false` selects the gvisor
        // userspace stack, same as OpenVPN. Only non-empty fields are
        // emitted, like the OpenVPN mapping. `dns` is display/import
        // only (no endpoint field) and `warp_license_key` is stored
        // only (Phase B) — neither is emitted here.
        if (private_key.trimmed().isEmpty()) {
            result.error = QObject::tr("WireGuard private key is empty");
            return result;
        }
        if (public_key.trimmed().isEmpty()) {
            result.error = QObject::tr("WireGuard peer public key is empty");
            return result;
        }
        if (serverAddress.trimmed().isEmpty()) {
            result.error = QObject::tr("WireGuard server address is empty");
            return result;
        }
        if (serverPort < 1 || serverPort > 65535) {
            result.error = QObject::tr("WireGuard server port is invalid");
            return result;
        }
        // `reserved` is the 3-byte WARP client_id, base64. An empty
        // value is a plain generic profile; a non-empty one must
        // decode to exactly 3 bytes, or the peer is misconfigured.
        QList<int> reserved;
        if (!reserved_base64.trimmed().isEmpty()) {
            auto bytes = QByteArray::fromBase64(reserved_base64.trimmed().toUtf8());
            if (bytes.isEmpty() || bytes.size() != 3) {
                result.error = QObject::tr("WireGuard reserved value is invalid (must be 3 bytes, base64)");
                return result;
            }
            for (auto b: bytes) reserved += (unsigned char) b;
        }

        QJsonObject endpoint{
            {"type", "wireguard"},
            {"system", false},
            {"private_key", private_key.trimmed()},
        };
        if (mtu > 0) endpoint["mtu"] = mtu;
        QJsonArray address;
        for (const auto &line: addresses.split("\n")) {
            if (!line.trimmed().isEmpty()) address += line.trimmed();
        }
        if (!address.isEmpty()) endpoint["address"] = address;

        QJsonObject peer{
            // Peer DNS fix (2026-12-11): resolve the peer domain here,
            // with the SYSTEM resolver, and emit a literal IP — the core's
            // runtime ResolvePeer (DNS rule engage -> dns-direct DoH
            // doh.pub) fails on some networks while a literal IP works.
            // The domain stays stored in the profile (display + next
            // start re-resolves it); on resolution failure the domain is
            // emitted unchanged (today's behaviour). IPv4 is preferred:
            // an IPv6-only answer would fail with ENETUNREACH on
            // IPv4-only machines.
            {"address", ResolveDomainPreferIPv4(serverAddress.trimmed())},
            {"port", serverPort},
            {"public_key", public_key.trimmed()},
        };
        if (!preshared_key.trimmed().isEmpty()) peer["pre_shared_key"] = preshared_key.trimmed();
        QJsonArray allowedIps;
        for (const auto &ip: allowed_ips.split(",")) {
            if (!ip.trimmed().isEmpty()) allowedIps += ip.trimmed();
        }
        if (!allowedIps.isEmpty()) peer["allowed_ips"] = allowedIps;
        if (persistent_keepalive > 0) peer["persistent_keepalive_interval"] = persistent_keepalive;
        if (!reserved.isEmpty()) {
            QJsonArray reservedJson;
            for (auto b: reserved) reservedJson += b;
            peer["reserved"] = reservedJson;
        }
        endpoint["peers"] = QJsonArray{peer};

        result.endpoint = endpoint;
        return result;
    }
} // namespace WaslaGui_fmt
