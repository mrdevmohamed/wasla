#pragma once

#include <QJsonObject>
#include <QJsonArray>

#include "main/WaslaGui.hpp"

namespace WaslaGui_fmt {
    struct CoreObjOutboundBuildResult {
    public:
        QJsonObject outbound;
        // Endpoint object for beans that map to a sing-box endpoint
        // instead of an outbound (OpenVPN: `openvpn-client`,
        // WireGuard: `wireguard`).
        // ConfigBuilder puts it in the top-level `endpoints` array
        // under the same tag scheme as outbounds; `outbound` stays
        // empty for such beans. Empty for most beans.
        QJsonObject endpoint;
        // Extra outbounds the main outbound dials through (Phase 2a:
        // the stock `http` proxy outbound for SSH-over-CONNECT).
        // ConfigBuilder tags each one and, for the first, sets
        // `detour` on the main outbound. Empty for most beans.
        QJsonArray extra_outbounds;
        QString error;
    };

    struct ExternalBuildResult {
    public:
        QString program;
        QStringList env;
        QStringList arguments;
        //
        QString tag;
        //
        QString error;
        QString config_export;
    };

    class AbstractBean : public JsonStore {
    public:
        int version;

        QString name = "";
        QString serverAddress = "127.0.0.1";
        int serverPort = 1080;

        QString custom_config = "";
        QString custom_outbound = "";

        explicit AbstractBean(int version);

        //

        QString ToWaslaShareLink(const QString &type);

        void ResolveDomainToIP(const std::function<void()> &onFinished);

        //

        [[nodiscard]] virtual QString DisplayAddress();

        [[nodiscard]] virtual QString DisplayName();

        virtual QString DisplayCoreType() { return software_core_name; };

        virtual QString DisplayType() { return {}; };

        // Whether this bean maps to a sing-box endpoint instead of an
        // outbound (OpenVPN, WireGuard). ConfigBuilder uses it for the
        // chain SOCKS-gateway / next-hop-tag decisions; false for
        // ordinary outbound beans.
        virtual bool MapsToEndpoint() const { return false; };

        virtual QString DisplayTypeAndName();

        //

        virtual int NeedExternal(bool isFirstProfile) { return 0; };

        virtual CoreObjOutboundBuildResult BuildCoreObjSingBox() { return {}; };

        virtual ExternalBuildResult BuildExternal(int mapping_port, int socks_port, int external_stat) { return {}; };

        virtual QString ToShareLink() { return {}; };
    };

} // namespace WaslaGui_fmt
