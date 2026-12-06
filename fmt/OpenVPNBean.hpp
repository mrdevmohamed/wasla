#pragma once

#include "fmt/AbstractBean.hpp"

namespace WaslaGui_fmt {
    // OpenVPN profile (Phase A, TLS-only v1). Maps to the stock sing-box
    // 1.14.7 `openvpn-client` ENDPOINT (option/openvpn.go), not an
    // outbound — see OpenVPNBean::BuildCoreObjSingBox, which fills
    // CoreObjOutboundBuildResult::endpoint. The endpoint-vs-outbound
    // difference is invisible to the user: the profile is a normal row
    // (DisplayType "OpenVPN"), chainable, and a valid PR #29 Host ->
    // Profile route target (sing-box's OutboundManager resolves route
    // and detour tags against endpoints too).
    //
    // TLS mode only in v1: sing-box rejects `cipher` and `key_direction`
    // in TLS mode (use data_ciphers / data_ciphers_fallback and
    // tls.control_wrap.direction instead), and `tls` is required. A
    // static-key (.ovpn `secret`) profile is rejected by the importer
    // with a clear error. Fields that sing-box has no equivalent for
    // (e.g. explicit `route` lines) are reported as import warnings,
    // never silently stored.
    class OpenVPNBean : public AbstractBean {
    public:
        // "tls" (v1 only). Kept as a field so a later static-key mode
        // has a slot; the mapper only supports "tls" for now.
        QString mode = "tls";
        // Network for the remote(s): udp, udp4, udp6, tcp, tcp4, tcp6.
        // sing-box defaults to udp when empty; we always emit it.
        QString network = "udp";

        // auth-user-pass: the server requires a username/password.
        // The .ovpn file never carries them (a file path argument is
        // never read — it may contain a password), so they are left
        // empty for the editor to prompt for.
        QString username = "";
        QString password = "";
        bool auth_user_pass = false;

        // CA / client certificate / client key. Inline PEM text wins
        // over the path when both are set (sing-box materialSource).
        // sing-box tls.certificate IS the CA (certificateAuthority).
        QString ca_text = "";
        QString ca_path = "";
        QString cert_text = "";
        QString cert_path = "";
        QString key_text = "";
        QString key_path = "";

        // Control-channel wrap: tls-auth / tls-crypt / tls-crypt-v2.
        // tls_wrap_direction is "server" | "client" (tls-auth only);
        // .ovpn key-direction 0 -> "server", 1 -> "client".
        QString tls_wrap_type = "";
        QString tls_wrap_key = "";
        QString tls_wrap_key_path = "";
        QString tls_wrap_direction = "";

        // TLS verification: verify-x509-name / tls-remote, and
        // remote-cert-tls / remote-cert-eku. Empty means sing-box
        // defaults (remote_certificate_tls defaults to "server").
        QString tls_server_name = "";
        QString tls_remote_cert = "";
        QString tls_remote_cert_eku = "";

        // Data-channel ciphers. In TLS mode .ovpn `cipher` is the
        // fallback (OpenVPN treats it as data-ciphers-fallback), so the
        // importer maps `cipher` -> data_ciphers_fallback and
        // `data-ciphers` -> data_ciphers. `cipher` is never emitted in
        // TLS mode: sing-box rejects it there.
        QString data_ciphers = ""; // comma-separated, e.g. "AES-128-CBC"
        QString data_ciphers_fallback = "";
        QString auth = ""; // digest, e.g. "SHA1"

        // Compression: `compress` -> compression, `comp-lzo` ->
        // compression_lzo.
        QString compression = "";
        QString compression_lzo = "";
        QString topology = ""; // net30, p2p, subnet

        int mtu = 0; // tun-mtu, 0 = sing-box default
        int mss_fix = 0;
        int fragment = 0;
        int explicit_exit_notify = 0;
        int route_metric = 0;

        bool redirect_gateway = false;
        QString redirect_gateway_flags = ""; // comma-separated, e.g. "def1"
        bool redirect_private = false;
        bool route_no_pull = false;
        bool block_ipv6 = false;
        bool remote_random = false;

        // Extra `remote` lines beyond serverAddress/serverPort, one
        // "host port [proto]" per line. The mapper emits them as
        // servers[1..]; a per-server proto is emitted only when it
        // differs from the top-level network.
        QString extra_remotes = "";

        OpenVPNBean() : AbstractBean(0) {
            // OpenVPN default port, not the AbstractBean default (1080).
            serverPort = 1194;
            _add(new configItem("mode", &mode, itemType::string));
            _add(new configItem("network", &network, itemType::string));
            _add(new configItem("username", &username, itemType::string));
            _add(new configItem("password", &password, itemType::string));
            _add(new configItem("auth_user_pass", &auth_user_pass, itemType::boolean));
            _add(new configItem("ca_text", &ca_text, itemType::string));
            _add(new configItem("ca_path", &ca_path, itemType::string));
            _add(new configItem("cert_text", &cert_text, itemType::string));
            _add(new configItem("cert_path", &cert_path, itemType::string));
            _add(new configItem("key_text", &key_text, itemType::string));
            _add(new configItem("key_path", &key_path, itemType::string));
            _add(new configItem("tls_wrap_type", &tls_wrap_type, itemType::string));
            _add(new configItem("tls_wrap_key", &tls_wrap_key, itemType::string));
            _add(new configItem("tls_wrap_key_path", &tls_wrap_key_path, itemType::string));
            _add(new configItem("tls_wrap_direction", &tls_wrap_direction, itemType::string));
            _add(new configItem("tls_server_name", &tls_server_name, itemType::string));
            _add(new configItem("tls_remote_cert", &tls_remote_cert, itemType::string));
            _add(new configItem("tls_remote_cert_eku", &tls_remote_cert_eku, itemType::string));
            _add(new configItem("data_ciphers", &data_ciphers, itemType::string));
            _add(new configItem("data_ciphers_fallback", &data_ciphers_fallback, itemType::string));
            _add(new configItem("auth", &auth, itemType::string));
            _add(new configItem("compression", &compression, itemType::string));
            _add(new configItem("compression_lzo", &compression_lzo, itemType::string));
            _add(new configItem("topology", &topology, itemType::string));
            _add(new configItem("mtu", &mtu, itemType::integer));
            _add(new configItem("mss_fix", &mss_fix, itemType::integer));
            _add(new configItem("fragment", &fragment, itemType::integer));
            _add(new configItem("explicit_exit_notify", &explicit_exit_notify, itemType::integer));
            _add(new configItem("route_metric", &route_metric, itemType::integer));
            _add(new configItem("redirect_gateway", &redirect_gateway, itemType::boolean));
            _add(new configItem("redirect_gateway_flags", &redirect_gateway_flags, itemType::string));
            _add(new configItem("redirect_private", &redirect_private, itemType::boolean));
            _add(new configItem("route_no_pull", &route_no_pull, itemType::boolean));
            _add(new configItem("block_ipv6", &block_ipv6, itemType::boolean));
            _add(new configItem("remote_random", &remote_random, itemType::boolean));
            _add(new configItem("extra_remotes", &extra_remotes, itemType::string));
        };

        QString DisplayType() override { return "OpenVPN"; };

        // This bean maps to a sing-box endpoint, not an outbound
        // (see ConfigBuilder::BuildChainInternal).
        bool MapsToEndpoint() const override { return true; };

        // With a UDP network (the default — sing-box defaults to
        // udp when empty) the tunnel dials UDP, so this endpoint
        // needs a UDP detour like WireGuard does: detouring it
        // through a TCP-only hop (SSH, HTTP proxy) can never come
        // up. With a TCP network it dials plain TCP through the
        // detour, which works (PR #34 proved OpenVPN-over-VLESS).
        bool NeedsUdpDetour() const override {
            auto net = network.toLower();
            return net.isEmpty() || net.startsWith("udp");
        };

        CoreObjOutboundBuildResult BuildCoreObjSingBox() override;

        // Parse a .ovpn profile file's text into this bean. Unknown
        // directives are collected into *warnings (when non-null) and
        // skipped, never a hard fail. Returns false only when the file
        // cannot be an OpenVPN client profile at all (no remote, tap
        // device, static-key mode) — result.error-style: the reason is
        // appended to *warnings as well so the caller can show it.
        // Key/cert material is stored on the bean like the SSH private
        // key is — never in a link (there is no ovpn:// scheme in v1).
        bool TryParseOvpnText(const QString &text, QStringList *warnings = nullptr);

        // Cheap detector for the import path: pasted/file text that
        // looks like a .ovpn profile (not a link, not a subscription).
        static bool LooksLikeOvpnText(const QString &text);
    };
} // namespace WaslaGui_fmt
