#pragma once

#include "fmt/AbstractBean.hpp"

namespace WaslaGui_fmt {
    class SSHBean : public AbstractBean {
    public:
        static constexpr const char *auth_Password = "password";
        static constexpr const char *auth_PrivateKey = "private_key";
        static constexpr const char *auth_KeyAndPassphrase = "key+passphrase";

        QString user = "";
        QString password = "";
        QString auth_method = auth_Password;
        QString private_key = "";
        QString private_key_path = "";
        QString private_key_passphrase = "";
        QString host_key = "";
        QString client_version = "";

        // Phase 2b transport (TLS/SNI). transport_type "" == direct
        // (stock behavior, no `transport` object emitted). "tls" wraps
        // the SSH handshake in TLS to the front (serverAddress).
        // Phase 2e ("tls+payload") reuses the 2b TLS fields AND the
        // 2c payload fields below — no new bean fields: the
        // composition is transport_type + the existing fields.
        QString transport_type = "";
        QString transport_sni = "";
        bool transport_insecure = false;
        QString transport_alpn = "";
        QString transport_utls_fingerprint = "";

        // Phase 2a transport (HTTP proxy / CONNECT). transport_type
        // "http" dials the sshd through a stock sing-box `http`
        // outbound (CONNECT, with proxy auth) via `detour` — no core
        // change, no `transport` object. The proxy is the front
        // endpoint; serverAddress/serverPort stay the sshd address.
        QString transport_proxy_server = "";
        int transport_proxy_port = 80;
        QString transport_proxy_user = "";
        QString transport_proxy_password = "";

        // Phase 2c transport (custom payload). transport_type
        // "payload" dials the FRONT proxy (serverAddress/serverPort
        // — the profile's Address/Port at the top of the dialog) over
        // plain TCP, writes transport_payload with substitutions,
        // validates the proxy's HTTP response (200/101) when
        // transport_check_response is on, then starts SSH to the real
        // sshd (transport_ssh_host/transport_ssh_port — empty host
        // means the front host, port defaults to 22, which is right
        // for the provider presets where front == sshd host).
        // The 2a proxy fields are NOT reused here: the front is the
        // profile address, not a second endpoint.
        QString transport_payload = "";

        // Phase 2d transport (WebSocket). transport_type "ws" /
        // "wss" dials the FRONT WS endpoint (serverAddress/
        // serverPort — the profile's Address/Port at the top of the
        // dialog) over plain TCP, upgrades it to WebSocket, then
        // starts SSH to the real sshd (transport_ssh_host/
        // transport_ssh_port — empty host means the front host,
        // port defaults to 22, same as payload). ws_path defaults
        // to "/" and ws_host to the front host when empty; the
        // extra headers are one "Name: value" line each. For wss
        // the TLS group (sni/insecure/alpn/utls_fingerprint, the
        // 2b fields) applies on top of the WS upgrade.
        QString transport_ws_path = "/";
        QString transport_ws_host = "";
        QString transport_ws_headers = "";
        QString transport_ssh_host = "";
        int transport_ssh_port = 22;
        bool transport_check_response = true;

        SSHBean() : AbstractBean(0) {
            // SSH default port, not the AbstractBean default (1080).
            serverPort = 22;
            _add(new configItem("user", &user, itemType::string));
            _add(new configItem("pass", &password, itemType::string));
            _add(new configItem("auth_method", &auth_method, itemType::string));
            _add(new configItem("private_key", &private_key, itemType::string));
            _add(new configItem("private_key_path", &private_key_path, itemType::string));
            _add(new configItem("private_key_passphrase", &private_key_passphrase, itemType::string));
            _add(new configItem("host_key", &host_key, itemType::string));
            _add(new configItem("client_version", &client_version, itemType::string));
            _add(new configItem("transport_type", &transport_type, itemType::string));
            _add(new configItem("transport_sni", &transport_sni, itemType::string));
            _add(new configItem("transport_insecure", &transport_insecure, itemType::boolean));
            _add(new configItem("transport_alpn", &transport_alpn, itemType::string));
            _add(new configItem("transport_utls_fingerprint", &transport_utls_fingerprint, itemType::string));
            _add(new configItem("transport_proxy_server", &transport_proxy_server, itemType::string));
            _add(new configItem("transport_proxy_port", &transport_proxy_port, itemType::integer));
            _add(new configItem("transport_proxy_user", &transport_proxy_user, itemType::string));
            _add(new configItem("transport_proxy_password", &transport_proxy_password, itemType::string));
            _add(new configItem("transport_payload", &transport_payload, itemType::string));
            _add(new configItem("transport_ws_path", &transport_ws_path, itemType::string));
            _add(new configItem("transport_ws_host", &transport_ws_host, itemType::string));
            _add(new configItem("transport_ws_headers", &transport_ws_headers, itemType::string));
            _add(new configItem("transport_ssh_host", &transport_ssh_host, itemType::string));
            _add(new configItem("transport_ssh_port", &transport_ssh_port, itemType::integer));
            _add(new configItem("transport_check_response", &transport_check_response, itemType::boolean));
        };

        QString DisplayType() override { return "SSH"; };

        // The sing-box `ssh` outbound is TCP-only: its ListenPacket
        // returns os.ErrInvalid ("invalid argument"). A UDP-needing
        // hop (WireGuard, UDP OpenVPN) detouring through SSH can
        // never send its handshake — ConfigBuilder refuses such a
        // chain instead of emitting it.
        bool SupportsUdpDetour() const override { return false; };

        CoreObjOutboundBuildResult BuildCoreObjSingBox() override;

        bool TryParseLink(const QString &link);

        QString ToShareLink() override;
    };
} // namespace WaslaGui_fmt
