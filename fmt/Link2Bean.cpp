#include "db/ProxyEntity.hpp"
#include "fmt/includes.h"

#include <QMap>
#include <QRegularExpression>
#include <QUrlQuery>

namespace WaslaGui_fmt {

#define DECODE_V2RAY_N_1                                                                                                        \
    QString linkN = DecodeB64IfValid(SubStrBefore(SubStrAfter(link, "://"), "#"), QByteArray::Base64Option::Base64UrlEncoding); \
    if (linkN.isEmpty()) return false;                                                                                          \
    auto hasRemarks = link.contains("#");                                                                                       \
    if (hasRemarks) linkN += "#" + SubStrAfter(link, "#");                                                                      \
    auto url = QUrl("https://" + linkN);

    bool SocksHttpBean::TryParseLink(const QString &link) {
        auto url = QUrl(link);
        if (!url.isValid()) return false;
        auto query = GetQuery(url);

        if (link.startsWith("socks4")) socks_http_type = type_Socks4;
        if (link.startsWith("http")) socks_http_type = type_HTTP;
        name = url.fragment(QUrl::FullyDecoded);
        serverAddress = url.host();
        serverPort = url.port();
        username = url.userName();
        password = url.password();
        if (serverPort == -1) serverPort = socks_http_type == type_HTTP ? 443 : 1080;

        // v2rayN fmt
        if (password.isEmpty() && !username.isEmpty()) {
            QString n = DecodeB64IfValid(username);
            if (!n.isEmpty()) {
                username = SubStrBefore(n, ":");
                password = SubStrAfter(n, ":");
            }
        }

        stream->security = GetQueryValue(query, "security", "");
        stream->sni = GetQueryValue(query, "sni");
        if (link.startsWith("https")) stream->security = "tls";

        return !serverAddress.isEmpty();
    }

    bool TrojanVLESSBean::TryParseLink(const QString &link) {
        auto url = QUrl(link);
        if (!url.isValid()) return false;
        auto query = GetQuery(url);

        name = url.fragment(QUrl::FullyDecoded);
        serverAddress = url.host();
        serverPort = url.port();
        password = url.userName();
        if (serverPort == -1) serverPort = 443;

        // security

        auto type = GetQueryValue(query, "type", "tcp");
        if (type == "h2") {
            type = "http";
        }
        stream->network = type;

        if (proxy_type == proxy_Trojan) {
            stream->security = GetQueryValue(query, "security", "tls").replace("reality", "tls").replace("none", "");
        } else {
            stream->security = GetQueryValue(query, "security", "").replace("reality", "tls").replace("none", "");
        }
        auto sni1 = GetQueryValue(query, "sni");
        auto sni2 = GetQueryValue(query, "peer");
        if (!sni1.isEmpty()) stream->sni = sni1;
        if (!sni2.isEmpty()) stream->sni = sni2;
        stream->alpn = GetQueryValue(query, "alpn");
        if (!query.queryItemValue("allowInsecure").isEmpty()) stream->allow_insecure = true;
        stream->reality_pbk = GetQueryValue(query, "pbk", "");
        stream->reality_sid = GetQueryValue(query, "sid", "");
        stream->reality_spx = GetQueryValue(query, "spx", "");
        stream->utlsFingerprint = GetQueryValue(query, "fp", "");
        if (stream->utlsFingerprint.isEmpty()) {
            stream->utlsFingerprint = WaslaGui::dataStore->utlsFingerprint;
        }

        // type
        if (stream->network == "ws") {
            stream->path = GetQueryValue(query, "path", "");
            stream->host = GetQueryValue(query, "host", "");
        } else if (stream->network == "http") {
            stream->path = GetQueryValue(query, "path", "");
            stream->host = GetQueryValue(query, "host", "").replace("|", ",");
        } else if (stream->network == "httpupgrade") {
            stream->path = GetQueryValue(query, "path", "");
            stream->host = GetQueryValue(query, "host", "");
        } else if (stream->network == "grpc") {
            stream->path = GetQueryValue(query, "serviceName", "");
        } else if (stream->network == "tcp") {
            if (GetQueryValue(query, "headerType") == "http") {
                stream->header_type = "http";
                stream->host = GetQueryValue(query, "host", "");
                stream->path = GetQueryValue(query, "path", "");
            }
        }

        // protocol
        if (proxy_type == proxy_VLESS) {
            flow = GetQueryValue(query, "flow", "");
        }

        return !(password.isEmpty() || serverAddress.isEmpty());
    }

    bool ShadowSocksBean::TryParseLink(const QString &link) {
        if (SubStrBefore(link, "#").contains("@")) {
            // SS
            auto url = QUrl(link);
            if (!url.isValid()) return false;

            name = url.fragment(QUrl::FullyDecoded);
            serverAddress = url.host();
            serverPort = url.port();

            if (url.password().isEmpty()) {
                // traditional format
                auto method_password = DecodeB64IfValid(url.userName(), QByteArray::Base64Option::Base64UrlEncoding);
                if (method_password.isEmpty()) return false;
                method = SubStrBefore(method_password, ":");
                password = SubStrAfter(method_password, ":");
            } else {
                // 2022 format
                method = url.userName();
                password = url.password();
            }

            auto query = GetQuery(url);
            plugin = query.queryItemValue("plugin").replace("simple-obfs;", "obfs-local;");
        } else {
            // v2rayN
            DECODE_V2RAY_N_1

            if (hasRemarks) name = url.fragment(QUrl::FullyDecoded);
            serverAddress = url.host();
            serverPort = url.port();
            method = url.userName();
            password = url.password();
        }
        return !(serverAddress.isEmpty() || method.isEmpty() || password.isEmpty());
    }

    bool VMessBean::TryParseLink(const QString &link) {
        // V2RayN Format
        auto linkN = DecodeB64IfValid(SubStrAfter(link, "vmess://"));
        if (!linkN.isEmpty()) {
            auto objN = QString2QJsonObject(linkN);
            if (objN.isEmpty()) return false;
            // REQUIRED
            uuid = objN["id"].toString();
            serverAddress = objN["add"].toString();
            serverPort = objN["port"].toVariant().toInt();
            // OPTIONAL
            name = objN["ps"].toString();
            aid = objN["aid"].toVariant().toInt();
            stream->host = objN["host"].toString();
            stream->path = objN["path"].toString();
            stream->sni = objN["sni"].toString();
            stream->header_type = objN["type"].toString();
            auto net = objN["net"].toString();
            if (!net.isEmpty()) {
                if (net == "h2") {
                    net = "http";
                }
                stream->network = net;
            }
            auto scy = objN["scy"].toString();
            if (!scy.isEmpty()) security = scy;
            // TLS (XTLS?)
            stream->security = objN["tls"].toString();
            // TODO quic & kcp
            return true;
        } else {
            // https://github.com/XTLS/Xray-core/discussions/716
            auto url = QUrl(link);
            if (!url.isValid()) return false;
            auto query = GetQuery(url);

            name = url.fragment(QUrl::FullyDecoded);
            serverAddress = url.host();
            serverPort = url.port();
            uuid = url.userName();
            if (serverPort == -1) serverPort = 443;

            aid = 0; // “此分享标准仅针对 VMess AEAD 和 VLESS。”
            security = GetQueryValue(query, "encryption", "auto");

            // security
            auto type = GetQueryValue(query, "type", "tcp");
            if (type == "h2") {
                type = "http";
            }
            stream->network = type;
            stream->security = GetQueryValue(query, "security", "tls").replace("reality", "tls");
            auto sni1 = GetQueryValue(query, "sni");
            auto sni2 = GetQueryValue(query, "peer");
            if (!sni1.isEmpty()) stream->sni = sni1;
            if (!sni2.isEmpty()) stream->sni = sni2;
            if (!query.queryItemValue("allowInsecure").isEmpty()) stream->allow_insecure = true;
            stream->reality_pbk = GetQueryValue(query, "pbk", "");
            stream->reality_sid = GetQueryValue(query, "sid", "");
            stream->reality_spx = GetQueryValue(query, "spx", "");
            stream->utlsFingerprint = GetQueryValue(query, "fp", "");
            if (stream->utlsFingerprint.isEmpty()) {
                stream->utlsFingerprint = WaslaGui::dataStore->utlsFingerprint;
            }

            // type
            if (stream->network == "ws") {
                stream->path = GetQueryValue(query, "path", "");
                stream->host = GetQueryValue(query, "host", "");
            } else if (stream->network == "http") {
                stream->path = GetQueryValue(query, "path", "");
                stream->host = GetQueryValue(query, "host", "").replace("|", ",");
            } else if (stream->network == "httpupgrade") {
                stream->path = GetQueryValue(query, "path", "");
                stream->host = GetQueryValue(query, "host", "");
            } else if (stream->network == "grpc") {
                stream->path = GetQueryValue(query, "serviceName", "");
            } else if (stream->network == "tcp") {
                if (GetQueryValue(query, "headerType") == "http") {
                    stream->header_type = "http";
                    stream->path = GetQueryValue(query, "path", "");
                    stream->host = GetQueryValue(query, "host", "");
                }
            }
            return !(uuid.isEmpty() || serverAddress.isEmpty());
        }

        return false;
    }

    bool NaiveBean::TryParseLink(const QString &link) {
        auto url = QUrl(link);
        if (!url.isValid()) return false;

        protocol = url.scheme().replace("naive+", "");
        if (protocol != "https" && protocol != "quic") return false;

        name = url.fragment(QUrl::FullyDecoded);
        serverAddress = url.host();
        serverPort = url.port();
        username = url.userName();
        password = url.password();

        return !(username.isEmpty() || password.isEmpty() || serverAddress.isEmpty());
    }

    bool SSHBean::TryParseLink(const QString &link) {
        // ssh://[user[:password]@]host[:port][?params]#name
        // Private keys are never in links; unknown query params are
        // ignored (forward-compat for Phase 2 transport params).
        auto url = QUrl(link);
        if (!url.isValid()) return false;
        auto query = GetQuery(url);

        name = url.fragment(QUrl::FullyDecoded);
        serverAddress = url.host();
        serverPort = url.port();
        user = url.userName();
        password = url.password();
        if (serverPort == -1) serverPort = 22;

        // Optional host-key pin (design §5: fingerprint=...).
        auto fingerprint = GetQueryValue(query, "fingerprint", "");
        if (!fingerprint.isEmpty()) host_key = fingerprint;

        // Phase 2b transport params (design §5): transport=tls&sni=...
        // Unknown transport values are ignored (forward-compat for
        // later phases); keys are never in links.
        auto transport = GetQueryValue(query, "transport", "");
        if (transport == "tls") {
            transport_type = "tls";
            transport_sni = GetQueryValue(query, "sni", "");
            transport_insecure = QStringList{"1", "true"}.contains(GetQueryValue(query, "insecure", ""));
            transport_alpn = GetQueryValue(query, "alpn", "");
            transport_utls_fingerprint = GetQueryValue(query, "utls", "");
        } else if (transport == "http") {
            // Phase 2a: transport=http&proxy=host:port[&proxy_user=...].
            // The proxy password is NEVER in links (same rule as
            // private keys) — it is re-entered in the editor.
            transport_type = "http";
            auto proxy = GetQueryValue(query, "proxy", "");
            auto sep = proxy.lastIndexOf(':');
            if (sep > 0) {
                transport_proxy_server = proxy.left(sep);
                auto port = proxy.mid(sep + 1).toInt();
                transport_proxy_port = port > 0 ? port : 80;
            } else if (!proxy.isEmpty()) {
                transport_proxy_server = proxy;
                transport_proxy_port = 80;
            }
            transport_proxy_user = GetQueryValue(query, "proxy_user", "");
        } else if (transport == "payload") {
            // Phase 2c: transport=payload&payload=<URL-encoded
            // template>&proxy=host:port&ssh_host=&ssh_port=
            // [&check_response=0]. The payload may also be base64
            // with a `b64:` prefix. The proxy password is NEVER in
            // links (same rule as private keys) — if the front needs
            // auth, the template itself carries a
            // Proxy-Authorization header.
            transport_type = "payload";
            auto payloadParam = GetQueryValue(query, "payload", "");
            if (payloadParam.startsWith("b64:")) {
                transport_payload = QString::fromUtf8(QByteArray::fromBase64(payloadParam.mid(4).toUtf8()));
            } else {
                transport_payload = payloadParam;
            }
            // proxy=host:port names the front endpoint (same value
            // as the authority — kept for symmetry with
            // transport=http); it wins over the authority when both
            // are present.
            auto proxy = GetQueryValue(query, "proxy", "");
            auto sep = proxy.lastIndexOf(':');
            if (sep > 0) {
                serverAddress = proxy.left(sep);
                auto port = proxy.mid(sep + 1).toInt();
                if (port > 0) serverPort = port;
            } else if (!proxy.isEmpty()) {
                serverAddress = proxy;
            }
            transport_ssh_host = GetQueryValue(query, "ssh_host", "");
            auto sshPort = GetQueryValue(query, "ssh_port", "").toInt();
            transport_ssh_port = sshPort > 0 ? sshPort : 22;
            auto check = GetQueryValue(query, "check_response", "");
            transport_check_response = check.isEmpty() || QStringList{"1", "true"}.contains(check);
        } else if (transport == "tls+payload") {
            // Phase 2e: transport=tls+payload&sni=...&insecure=1
            // &alpn=...&utls=...&payload=<URL-encoded template>
            // &proxy=host:port&ssh_host=&ssh_port=[&check_response=0].
            // The union of the tls and payload import forms: the
            // payload also accepts a `b64:` prefix, the proxy=
            // host:port names the front endpoint (same value as the
            // authority — it wins over the authority when both are
            // present), and the proxy password / private keys are
            // NEVER in links.
            transport_type = "tls+payload";
            transport_sni = GetQueryValue(query, "sni", "");
            transport_insecure = QStringList{"1", "true"}.contains(GetQueryValue(query, "insecure", ""));
            transport_alpn = GetQueryValue(query, "alpn", "");
            transport_utls_fingerprint = GetQueryValue(query, "utls", "");
            auto payloadParam = GetQueryValue(query, "payload", "");
            if (payloadParam.startsWith("b64:")) {
                transport_payload = QString::fromUtf8(QByteArray::fromBase64(payloadParam.mid(4).toUtf8()));
            } else {
                transport_payload = payloadParam;
            }
            auto proxy = GetQueryValue(query, "proxy", "");
            auto sep = proxy.lastIndexOf(':');
            if (sep > 0) {
                serverAddress = proxy.left(sep);
                auto port = proxy.mid(sep + 1).toInt();
                if (port > 0) serverPort = port;
            } else if (!proxy.isEmpty()) {
                serverAddress = proxy;
            }
            transport_ssh_host = GetQueryValue(query, "ssh_host", "");
            auto sshPort = GetQueryValue(query, "ssh_port", "").toInt();
            transport_ssh_port = sshPort > 0 ? sshPort : 22;
            auto check = GetQueryValue(query, "check_response", "");
            transport_check_response = check.isEmpty() || QStringList{"1", "true"}.contains(check);
        } else if (transport == "ws" || transport == "wss") {
            // Phase 2d: transport=ws|wss&path=/...&host=<WS Host
            // header>[&sni=...&insecure=1&alpn=...&utls=... for wss]
            // [&ssh_host=&ssh_port=]. The authority is the front
            // WS endpoint; the sshd defaults to front host / 22.
            // Extra ws_headers are not in links — they are set in
            // the editor. Private keys are NEVER in links.
            transport_type = transport;
            auto path = GetQueryValue(query, "path", "");
            transport_ws_path = path.isEmpty() ? "/" : path;
            transport_ws_host = GetQueryValue(query, "host", "");
            transport_ssh_host = GetQueryValue(query, "ssh_host", "");
            auto sshPort = GetQueryValue(query, "ssh_port", "").toInt();
            transport_ssh_port = sshPort > 0 ? sshPort : 22;
            if (transport == "wss") {
                transport_sni = GetQueryValue(query, "sni", "");
                transport_insecure = QStringList{"1", "true"}.contains(GetQueryValue(query, "insecure", ""));
                transport_alpn = GetQueryValue(query, "alpn", "");
                transport_utls_fingerprint = GetQueryValue(query, "utls", "");
            }
        }

        auth_method = auth_Password;
        return !(user.isEmpty() || serverAddress.isEmpty());
    }

    bool QUICBean::TryParseLink(const QString &link) {
        auto url = QUrl(link);
        auto query = QUrlQuery(url.query());
        if (url.host().isEmpty() || url.port() == -1) return false;

        if (url.scheme() == "tuic") {
            // by daeuniverse
            // https://github.com/daeuniverse/dae/discussions/182

            name = url.fragment(QUrl::FullyDecoded);
            serverAddress = url.host();
            if (serverPort == -1) serverPort = 443;
            serverPort = url.port();

            uuid = url.userName();
            password = url.password();

            congestionControl = query.queryItemValue("congestion_control");
            alpn = query.queryItemValue("alpn");
            sni = query.queryItemValue("sni");
            udpRelayMode = query.queryItemValue("udp_relay_mode");
            allowInsecure = query.queryItemValue("allow_insecure") == "1";
            disableSni = query.queryItemValue("disable_sni") == "1";
        } else if (QStringList{"hy2", "hysteria2"}.contains(url.scheme())) {
            name = url.fragment(QUrl::FullyDecoded);
            serverAddress = url.host();
            serverPort = url.port();
            hopPort = query.queryItemValue("mport");
            obfsPassword = query.queryItemValue("obfs-password");
            allowInsecure = QStringList{"1", "true"}.contains(query.queryItemValue("insecure"));

            if (url.password().isEmpty()) {
                password = url.userName();
            } else {
                password = url.userName() + ":" + url.password();
            }

            sni = query.queryItemValue("sni");
        }

        return true;
    }

    // --- OpenVPN (.ovpn file import, Phase A) ---

    namespace {
        // One token of a .ovpn directive line, with surrounding quotes
        // stripped (OpenVPN allows quoted arguments).
        QString OvpnUnquote(const QString &token) {
            auto t = token.trimmed();
            if (t.size() >= 2 && t.startsWith('"') && t.endsWith('"')) return t.mid(1, t.size() - 2);
            if (t.size() >= 2 && t.startsWith('\'') && t.endsWith('\'')) return t.mid(1, t.size() - 2);
            return t;
        }

        // .ovpn key-direction 0/1 -> sing-box tls-auth direction.
        // OpenVPN convention: the server side uses 0, the client 1.
        QString OvpnKeyDirection(const QString &value) {
            if (value == "0") return "server";
            if (value == "1") return "client";
            return "";
        }
    } // namespace

    bool OpenVPNBean::LooksLikeOvpnText(const QString &text) {
        if (!text.contains('\n')) return false;
        bool hasRemote = false;
        bool hasDevTun = false;
        bool hasClient = false;
        for (const auto &rawLine: text.split("\n")) {
            auto line = rawLine.trimmed();
            if (line.startsWith("<ca>") || line.startsWith("<cert>") || line.startsWith("<key>")) return true;
            if (line.startsWith("remote ")) hasRemote = true;
            if (line == "dev tun" || line.startsWith("dev tun ")) hasDevTun = true;
            if (line == "client") hasClient = true;
        }
        // A remote + tun device, or a client block naming a remote, is
        // a .ovpn profile — not a link and not a subscription.
        return (hasRemote && hasDevTun) || (hasRemote && hasClient);
    }

    bool OpenVPNBean::TryParseOvpnText(const QString &text, QStringList *warnings) {
        auto warn = [&](const QString &message) {
            if (warnings != nullptr) *warnings += message;
        };
        auto fail = [&](const QString &message) {
            warn(message);
            return false;
        };

        // First pass: collect inline material blocks (<ca>...</ca>
        // etc.) verbatim and the directive lines outside them.
        // <connection> blocks are transparent (their inner lines are
        // directives); any other unknown <...> block is captured and
        // ignored so its content is never mistaken for directives.
        static const QStringList materialBlocks = {
            "ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2",
            "secret", "dh", "pkcs12", "extra-certs",
        };
        QMap<QString, QString> blocks;
        QStringList directives;
        QString currentBlock;
        QStringList currentLines;
        for (const auto &rawLine: text.split("\n")) {
            auto line = rawLine.trimmed();
            if (!currentBlock.isEmpty()) {
                if (line == "</" + currentBlock + ">") {
                    if (materialBlocks.contains(currentBlock)) {
                        blocks[currentBlock] = currentLines.join("\n");
                    }
                    currentBlock.clear();
                    currentLines.clear();
                } else {
                    currentLines += rawLine; // keep original spacing inside blocks
                }
                continue;
            }
            if (line.startsWith("<") && line.endsWith(">") && !line.startsWith("</")) {
                auto tag = line.mid(1, line.size() - 2).trimmed().toLower();
                if (tag == "connection") continue; // transparent
                currentBlock = tag;
                currentLines.clear();
                continue;
            }
            directives += line;
        }
        if (!currentBlock.isEmpty()) {
            return fail(QObject::tr("Unclosed <%1> block in .ovpn file").arg(currentBlock));
        }

        // Static-key profiles are TLS-mode-incompatible and not
        // supported in v1: fail the whole import with a clear reason
        // instead of importing a profile that could never connect.
        if (blocks.contains("secret")) {
            return fail(QObject::tr("Static-key OpenVPN profiles are not supported in this version"));
        }

        // Known directives with no sing-box equivalent (client behavior
        // or already the default): silently ignored, no warning spam.
        static const QStringList silentIgnored = {
            "client", "nobind", "persist-key", "persist-tun", "resolv-retry",
            "verb", "mute", "connect-retry", "connect-retry-max", "ping",
            "ping-restart", "ping-exit", "reneg-sec", "hand-window",
            "tls-timeout", "float", "auth-nocache", "auth-token",
            "route-delay", "route-metric", "dhcp-option", "dhcp-renew",
            "setenv", "script-security", "up", "down", "user", "group",
            "persist-remote-ip", "remote-random-hostname", "tls-version-min",
            "tls-version-max", "key-method", "prng", "replay-window",
            "replay-persist", "single-session", "push-peer-info",
            "allow-pull-fqdn", "pull-filter", "ns-cert-type",
        };

        struct Remote {
            QString host;
            int port = 1194;
            QString proto;
        };
        QList<Remote> remotes;
        QString globalProto;
        QString tlsWrapDirectionFromKeyDirection; // from `key-direction`

        for (const auto &line: directives) {
            if (line.isEmpty() || line.startsWith('#') || line.startsWith(';')) continue;
            auto parts = line.split(QRegularExpression("\\s+"), Qt::SkipEmptyParts);
            if (parts.isEmpty()) continue;
            auto directive = parts[0].toLower();
            auto arg = [&](int i, const QString &def = "") {
                return i < parts.size() ? OvpnUnquote(parts[i]) : def;
            };

            if (directive == "dev" || directive == "dev-type") {
                auto dev = arg(1).toLower();
                if (dev == "tap") {
                    return fail(QObject::tr("TAP (layer 2) OpenVPN profiles are not supported"));
                }
                if (dev != "tun" && dev != "tun-ipv6" && !dev.isEmpty()) {
                    warn(QObject::tr("Unknown device type '%1' in .ovpn file").arg(dev));
                }
                continue;
            }
            if (directive == "proto") {
                auto proto = arg(1).toLower();
                if (proto == "tcp-client") proto = "tcp";
                if (proto == "tcp-server") {
                    return fail(QObject::tr("'proto tcp-server' is a server profile, not a client profile"));
                }
                if (QStringList{"udp", "udp4", "udp6", "tcp", "tcp4", "tcp6"}.contains(proto)) {
                    globalProto = proto;
                } else {
                    warn(QObject::tr("Unknown proto '%1' in .ovpn file").arg(proto));
                }
                continue;
            }
            if (directive == "remote") {
                Remote remote;
                remote.host = arg(1);
                if (remote.host.isEmpty()) continue;
                auto port = arg(2, "1194").toInt();
                remote.port = (port > 0 && port <= 65535) ? port : 1194;
                auto proto = arg(3).toLower();
                if (proto == "tcp-client") proto = "tcp";
                if (QStringList{"udp", "udp4", "udp6", "tcp", "tcp4", "tcp6"}.contains(proto)) {
                    remote.proto = proto;
                }
                remotes += remote;
                continue;
            }
            if (directive == "remote-random") {
                remote_random = true;
                continue;
            }
            if (directive == "secret" || directive == "static-key") {
                return fail(QObject::tr("Static-key OpenVPN profiles are not supported in this version"));
            }
            if (directive == "auth-user-pass") {
                auth_user_pass = true;
                if (parts.size() > 1) {
                    warn(QObject::tr("auth-user-pass file is not read; enter the username and password in the editor"));
                }
                continue;
            }
            if (directive == "ca") {
                ca_path = arg(1);
                continue;
            }
            if (directive == "cert") {
                cert_path = arg(1);
                continue;
            }
            if (directive == "key") {
                key_path = arg(1);
                continue;
            }
            if (directive == "tls-auth" || directive == "tls-crypt" || directive == "tls-crypt-v2") {
                tls_wrap_type = directive == "tls-auth" ? "tls_auth" : directive == "tls-crypt" ? "tls_crypt" : "tls_crypt_v2";
                tls_wrap_key_path = arg(1);
                // tls-auth takes a key-direction as 2nd argument.
                if (directive == "tls-auth" && parts.size() > 2) {
                    tls_wrap_direction = OvpnKeyDirection(arg(2));
                }
                continue;
            }
            if (directive == "key-direction") {
                tlsWrapDirectionFromKeyDirection = OvpnKeyDirection(arg(1));
                continue;
            }
            if (directive == "cipher") {
                // TLS mode: `cipher` is the data-ciphers fallback
                // (sing-box rejects `cipher` itself in TLS mode).
                data_ciphers_fallback = arg(1);
                continue;
            }
            if (directive == "data-ciphers") {
                // OpenVPN separates ciphers with ':' (and spaces).
                data_ciphers = arg(1).replace(":", ",");
                for (int i = 2; i < parts.size(); i++) {
                    data_ciphers += "," + OvpnUnquote(parts[i]).replace(":", ",");
                }
                continue;
            }
            if (directive == "data-ciphers-fallback") {
                data_ciphers_fallback = arg(1);
                continue;
            }
            if (directive == "auth") {
                auth = arg(1);
                continue;
            }
            if (directive == "comp-lzo") {
                // Bare `comp-lzo` means adaptive (OpenVPN default).
                auto mode = arg(1, "adaptive").toLower();
                if (QStringList{"no", "yes", "adaptive", "asym"}.contains(mode)) {
                    compression_lzo = mode;
                } else {
                    warn(QObject::tr("Unknown comp-lzo mode '%1' in .ovpn file").arg(mode));
                }
                continue;
            }
            if (directive == "compress") {
                // Bare `compress` means stub-v2 (OpenVPN default).
                auto mode = arg(1, "stub-v2").toLower();
                if (QStringList{"none", "no", "lz4", "lz4-v2", "stub", "stub-v2", "disabled", "off"}.contains(mode)) {
                    compression = mode;
                } else {
                    warn(QObject::tr("Unknown compress mode '%1' in .ovpn file").arg(mode));
                }
                continue;
            }
            if (directive == "redirect-gateway") {
                redirect_gateway = true;
                QStringList flags;
                for (int i = 1; i < parts.size(); i++) flags += OvpnUnquote(parts[i]);
                redirect_gateway_flags = flags.join(",");
                continue;
            }
            if (directive == "redirect-private") {
                redirect_private = true;
                continue;
            }
            if (directive == "route-nopull") {
                route_no_pull = true;
                continue;
            }
            if (directive == "block-ipv6") {
                block_ipv6 = true;
                continue;
            }
            if (directive == "tun-mtu") {
                mtu = arg(1).toInt();
                continue;
            }
            if (directive == "mssfix") {
                mss_fix = arg(1).toInt();
                continue;
            }
            if (directive == "fragment") {
                fragment = arg(1).toInt();
                continue;
            }
            if (directive == "explicit-exit-notify") {
                explicit_exit_notify = arg(1, "1").toInt();
                if (explicit_exit_notify <= 0) explicit_exit_notify = 1;
                continue;
            }
            if (directive == "route-metric") {
                route_metric = arg(1).toInt();
                continue;
            }
            if (directive == "topology") {
                auto value = arg(1).toLower();
                if (QStringList{"net30", "p2p", "subnet"}.contains(value)) {
                    topology = value;
                } else {
                    warn(QObject::tr("Unknown topology '%1' in .ovpn file").arg(value));
                }
                continue;
            }
            if (directive == "verify-x509-name" || directive == "tls-remote") {
                tls_server_name = arg(1);
                continue;
            }
            if (directive == "remote-cert-tls") {
                auto value = arg(1).toLower();
                if (QStringList{"server", "client", "none"}.contains(value)) {
                    tls_remote_cert = value;
                } else {
                    warn(QObject::tr("Unknown remote-cert-tls value '%1' in .ovpn file").arg(value));
                }
                continue;
            }
            if (directive == "remote-cert-eku") {
                tls_remote_cert_eku = arg(1);
                continue;
            }
            if (directive == "route" || directive == "route-ipv6" || directive == "ifconfig" ||
                directive == "ifconfig-ipv6" || directive == "crl-verify" || directive == "askpass") {
                warn(QObject::tr("Directive '%1' is not supported in this version and was skipped").arg(directive));
                continue;
            }
            if (silentIgnored.contains(directive)) continue;
            warn(QObject::tr("Unknown directive '%1' in .ovpn file was skipped").arg(directive));
        }

        if (remotes.isEmpty()) {
            return fail(QObject::tr("No 'remote' line found in .ovpn file"));
        }

        // Inline blocks win over file paths (same rule as the mapper:
        // sing-box materialSource prefers inline content).
        if (blocks.contains("ca")) ca_text = blocks["ca"].trimmed();
        if (blocks.contains("cert")) cert_text = blocks["cert"].trimmed();
        if (blocks.contains("key")) key_text = blocks["key"].trimmed();
        if (blocks.contains("tls-auth")) {
            tls_wrap_type = "tls_auth";
            tls_wrap_key = blocks["tls-auth"].trimmed();
        }
        if (blocks.contains("tls-crypt")) {
            tls_wrap_type = "tls_crypt";
            tls_wrap_key = blocks["tls-crypt"].trimmed();
        }
        if (blocks.contains("tls-crypt-v2")) {
            tls_wrap_type = "tls_crypt_v2";
            tls_wrap_key = blocks["tls-crypt-v2"].trimmed();
        }
        if (!tlsWrapDirectionFromKeyDirection.isEmpty() && tls_wrap_direction.isEmpty()) {
            tls_wrap_direction = tlsWrapDirectionFromKeyDirection;
        }

        // Remotes: first is the profile address/port; the rest are
        // extra_remotes. The top-level network is the global proto, or
        // the primary remote's proto when no global proto is set.
        auto first = remotes.first();
        serverAddress = first.host;
        serverPort = first.port;
        network = !globalProto.isEmpty() ? globalProto : (!first.proto.isEmpty() ? first.proto : "udp");
        QStringList extras;
        for (int i = 1; i < remotes.size(); i++) {
            auto entry = remotes[i].host + " " + QString::number(remotes[i].port);
            if (!remotes[i].proto.isEmpty()) entry += " " + remotes[i].proto;
            extras += entry;
        }
        extra_remotes = extras.join("\n");

        // TLS is the only mode in v1 and sing-box requires the tls
        // object; a profile with no CA at all still maps (system roots)
        // — the mapper always emits the tls object.
        mode = "tls";
        return true;
    }

    bool WireGuardBean::LooksLikeWgText(const QString &text) {
        if (!text.contains('\n')) return false;
        bool hasInterface = false;
        bool hasPeer = false;
        bool hasPrivateKey = false;
        for (const auto &rawLine: text.split("\n")) {
            auto line = rawLine.trimmed();
            if (line == "[Interface]") hasInterface = true;
            if (line == "[Peer]") hasPeer = true;
            if (line.startsWith("PrivateKey")) hasPrivateKey = true;
        }
        // A WireGuard .conf has both sections; a lone [Interface]
        // with a PrivateKey (e.g. a wgcf fragment) is one too.
        return (hasInterface && hasPeer) || (hasInterface && hasPrivateKey);
    }

    bool WireGuardBean::TryParseWgText(const QString &text, QStringList *warnings) {
        auto warn = [&](const QString &message) {
            if (warnings != nullptr) *warnings += message;
        };
        auto fail = [&](const QString &message) {
            warn(message);
            return false;
        };

        // Standard WireGuard .conf: [Interface] / [Peer] sections,
        // `Key = value` lines, `#`/`;` comments. A key may appear in
        // either section only where it belongs; a misplaced key is a
        // warning, never a hard fail. Multiple Address / AllowedIPs /
        // DNS lines accumulate. Unknown keys are warnings, never a
        // hard fail — only a file with no PrivateKey and no Peer at
        // all is rejected.
        QString section;
        QStringList interfaceAddresses;
        QStringList interfaceDns;
        QStringList peerAllowedIps;
        bool hasPrivateKey = false;
        bool hasPeer = false;
        // Endpoint may be "host:port" or "host" (port defaults to
        // 51820); IPv6 hosts may be bracketed ([::1]:51820).
        auto parseEndpoint = [&](const QString &value) {
            auto v = value.trimmed();
            if (v.isEmpty()) return;
            QString host;
            int port = 51820;
            if (v.startsWith('[')) {
                auto close = v.indexOf(']');
                if (close > 0) {
                    host = v.mid(1, close - 1);
                    auto rest = v.mid(close + 1);
                    if (rest.startsWith(':')) port = rest.mid(1).toInt();
                } else {
                    host = v;
                }
            } else if (v.count(':') == 1) {
                host = v.section(':', 0, 0);
                port = v.section(':', 1).toInt();
            } else {
                host = v;
            }
            if (!host.isEmpty()) serverAddress = host;
            if (port > 0 && port <= 65535) serverPort = port;
        };

        for (const auto &rawLine: text.split("\n")) {
            auto line = rawLine.trimmed();
            if (line.isEmpty() || line.startsWith('#') || line.startsWith(';')) continue;
            if (line.startsWith('[') && line.endsWith(']')) {
                section = line.mid(1, line.size() - 2).trimmed().toLower();
                if (section != "interface" && section != "peer") {
                    warn(QObject::tr("Unknown section '[%1]' in WireGuard file was skipped").arg(section));
                }
                continue;
            }
            auto eq = line.indexOf('=');
            if (eq < 0) {
                warn(QObject::tr("Line '%1' in WireGuard file was skipped (no '=')").arg(line));
                continue;
            }
            auto key = line.left(eq).trimmed();
            auto value = line.mid(eq + 1).trimmed();
            // Strip an inline trailing comment ("Key = value # note").
            auto hash = value.indexOf(" #");
            if (hash >= 0) value = value.left(hash).trimmed();

            if (section == "interface") {
                if (key == "PrivateKey") {
                    private_key = value;
                    hasPrivateKey = true;
                } else if (key == "Address") {
                    interfaceAddresses += value;
                } else if (key == "DNS") {
                    interfaceDns += value;
                } else if (key == "MTU") {
                    mtu = value.toInt();
                } else if (key == "ListenPort") {
                    // A client profile never listens; stored as a
                    // warning only, never emitted.
                    warn(QObject::tr("ListenPort is not used for a client profile and was skipped"));
                } else if (key == "PreUp" || key == "PreDown" || key == "PostUp" || key == "PostDown" ||
                           key == "SaveConfig" || key == "Table" || key == "FwMark") {
                    warn(QObject::tr("'%1' is not supported in this version and was skipped").arg(key));
                } else {
                    warn(QObject::tr("Unknown key '%1' in WireGuard file was skipped").arg(key));
                }
                continue;
            }
            if (section == "peer") {
                hasPeer = true;
                if (key == "PublicKey") {
                    public_key = value;
                } else if (key == "AllowedIPs") {
                    peerAllowedIps += value;
                } else if (key == "Endpoint") {
                    parseEndpoint(value);
                } else if (key == "PersistentKeepalive") {
                    persistent_keepalive = value.toInt();
                } else if (key == "PresharedKey") {
                    preshared_key = value;
                } else if (key == "Reserved") {
                    // wgcf writes the WARP client_id here as base64.
                    reserved_base64 = value;
                } else {
                    warn(QObject::tr("Unknown key '%1' in WireGuard file was skipped").arg(key));
                }
                continue;
            }
            // A key before any section header.
            warn(QObject::tr("Key '%1' outside any section in WireGuard file was skipped").arg(key));
        }

        if (!hasPrivateKey && !hasPeer) {
            return fail(QObject::tr("No PrivateKey and no [Peer] section found in WireGuard file"));
        }

        addresses = interfaceAddresses.join("\n");
        dns = interfaceDns.join(", ");
        // Keep the bean default ("0.0.0.0/0, ::/0") when the file
        // lists no AllowedIPs at all.
        if (!peerAllowedIps.isEmpty()) allowed_ips = peerAllowedIps.join(", ");
        return true;
    }

} // namespace WaslaGui_fmt