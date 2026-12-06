#pragma once

#include "fmt/AbstractBean.hpp"

namespace WaslaGui_fmt {
    // WireGuard profile (Phase A, generic — not WARP-specific). Maps
    // to the stock sing-box 1.14.7 `wireguard` ENDPOINT
    // (option/wireguard.go), not an outbound — see
    // WireGuardBean::BuildCoreObjSingBox, which fills
    // CoreObjOutboundBuildResult::endpoint. The endpoint-vs-outbound
    // difference is invisible to the user: the profile is a normal row
    // (DisplayType "WireGuard"), chainable, and a valid PR #29 Host ->
    // Profile route target (sing-box's OutboundManager resolves route
    // and detour tags against endpoints too). Same shape as OpenVPN
    // (PR #34): chain orders work via the endpoint `detour` field
    // (WireGuard-over-VLESS) and the SOCKS gateway (VLESS-over-WG).
    //
    // The peer endpoint host/port are the AbstractBean
    // serverAddress/serverPort (like OpenVPN's first remote), default
    // port 51820, edited at the top of the profile dialog and mirrored
    // in the editor's Peer section.
    //
    // DNS is stored for display/import only: sing-box has no DNS field
    // on the WireGuard endpoint (Wasla's GUI DNS setting applies), so
    // it is never emitted. `reserved_base64` is the 3-byte WARP
    // client_id (base64); empty for a generic WireGuard profile.
    // `warp_license_key` is stored only (WARP+ binding is Phase B
    // registration work) and never emitted.
    class WireGuardBean : public AbstractBean {
    public:
        QString private_key = "";
        // Interface addresses, one prefix per line, e.g.
        // "172.16.0.2/32\n2606:4700:110:xxxx::2/128".
        QString addresses = "";
        // DNS from the .conf, display/import only — never emitted.
        QString dns = "";
        int mtu = 1280;

        QString public_key = "";
        QString preshared_key = "";
        // Allowed IPs, comma-separated, e.g. "0.0.0.0/0, ::/0".
        QString allowed_ips = "0.0.0.0/0, ::/0";
        int persistent_keepalive = 25;
        // 3-byte WARP client_id, base64; empty for generic WireGuard.
        QString reserved_base64 = "";
        // WARP+ license key, stored only — never emitted (Phase B
        // binds it at registration time via wasla_core warp-register).
        QString warp_license_key = "";
        // WARP registration state (Phase B): the device/account ID
        // and access token returned by POST /reg, and the account
        // type ("free"/"plus"). Stored only, never emitted — the
        // endpoint is built from the keys/addresses above. Secrets
        // like the SSH passwords: never logged, never in PRs or
        // screenshots.
        QString warp_device_id = "";
        QString warp_token = "";
        QString warp_account_type = "";

        WireGuardBean() : AbstractBean(0) {
            // WireGuard default port, not the AbstractBean default (1080).
            serverPort = 51820;
            _add(new configItem("private_key", &private_key, itemType::string));
            _add(new configItem("addresses", &addresses, itemType::string));
            _add(new configItem("dns", &dns, itemType::string));
            _add(new configItem("mtu", &mtu, itemType::integer));
            _add(new configItem("public_key", &public_key, itemType::string));
            _add(new configItem("preshared_key", &preshared_key, itemType::string));
            _add(new configItem("allowed_ips", &allowed_ips, itemType::string));
            _add(new configItem("persistent_keepalive", &persistent_keepalive, itemType::integer));
            _add(new configItem("reserved_base64", &reserved_base64, itemType::string));
            _add(new configItem("warp_license_key", &warp_license_key, itemType::string));
            _add(new configItem("warp_device_id", &warp_device_id, itemType::string));
            _add(new configItem("warp_token", &warp_token, itemType::string));
            _add(new configItem("warp_account_type", &warp_account_type, itemType::string));
        };

        QString DisplayType() override { return "WireGuard"; };

        // This bean maps to a sing-box endpoint, not an outbound
        // (see ConfigBuilder::BuildChainInternal).
        bool MapsToEndpoint() const override { return true; };

        // WireGuard's handshake is UDP-only: this endpoint must be
        // the innermost hop of a chain, or detour through a
        // UDP-capable hop. Detouring it through a TCP-only hop
        // (SSH, HTTP proxy) fails with sing-box's bare
        // "invalid argument" forever — ConfigBuilder refuses such
        // a chain instead of emitting it (see VERDICT.md in
        // wasla-warp-live, 2026-12-06).
        bool NeedsUdpDetour() const override { return true; };

        CoreObjOutboundBuildResult BuildCoreObjSingBox() override;

        // Parse a standard WireGuard .conf text ([Interface]/[Peer])
        // into this bean. Unknown keys are collected into *warnings
        // (when non-null) and skipped, never a hard fail. Returns
        // false only when the text cannot be a WireGuard profile at
        // all (no PrivateKey and no Peer). Private keys are stored on
        // the bean like the SSH private key is — never in a link
        // (there is no wg:// scheme in v1).
        bool TryParseWgText(const QString &text, QStringList *warnings = nullptr);

        // Cheap detector for the import path: pasted/file text that
        // looks like a WireGuard .conf (not a link, not a subscription).
        static bool LooksLikeWgText(const QString &text);
    };
} // namespace WaslaGui_fmt
