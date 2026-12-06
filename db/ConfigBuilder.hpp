#pragma once

#include "ProxyEntity.hpp"
#include "sys/ExternalProcess.hpp"

namespace WaslaGui {
    class BuildConfigResult {
    public:
        QString error;
        QJsonObject coreConfig;

        QList<std::shared_ptr<WaslaGui_traffic::TrafficData>> outboundStats; // all, but not including "bypass" "block"
        std::shared_ptr<WaslaGui_traffic::TrafficData> outboundStat;         // main
        QStringList ignoreConnTag;

        std::list<std::shared_ptr<WaslaGui_fmt::ExternalBuildResult>> extRs;
    };

    class BuildConfigStatus {
    public:
        std::shared_ptr<BuildConfigResult> result;
        std::shared_ptr<ProxyEntity> ent;
        bool forTest;
        bool forExport;

        // priv
        QList<int> globalProfiles;

        // xxList is V2Ray format string list

        QStringList domainListDNSRemote;
        QStringList domainListDNSDirect;
        QStringList domainListRemote;
        QStringList domainListDirect;
        QStringList ipListRemote;
        QStringList ipListDirect;
        QStringList domainListBlock;
        QStringList ipListBlock;

        // config format

        QJsonArray routingRules;
        QJsonArray inbounds;
        QJsonArray outbounds;

        // Endpoints (sing-box `endpoints` array): beans that map to an
        // endpoint instead of an outbound (OpenVPN `openvpn-client`,
        // WireGuard `wireguard`).
        // They share the outbound tag namespace ("proxy", "g-<id>",
        // "c-<n>-<id>", "route-<id>") — sing-box's OutboundManager
        // resolves route-rule and detour tags against endpoints too,
        // so no separate tag scheme is needed.
        QJsonArray endpoints;

        // Loopback ports allocated for this config (external-core
        // mapping/socks ports + endpoint SOCKS gateways): MkPort()
        // asks the OS for a free port, but sequential calls can hand
        // back a port a previous call just released, so allocations
        // are recorded here and re-rolled on a duplicate.
        QList<int> usedLocalPorts;

        // rule-sets referenced by generated rules (geoip:/geosite: items
        // translated to local .srs files); emitted under route.rule_set.
        QStringList usedRuleSets;

        // Inbounds with sniffing enabled (mixed-in/tun-in); the sniff and
        // resolve route rules below target these (legacy inbound sniff
        // fields were removed in 1.13).
        QStringList sniffInbounds;
    };

    std::shared_ptr<BuildConfigResult> BuildConfig(const std::shared_ptr<ProxyEntity> &ent, bool forTest, bool forExport);

    void BuildConfigSingBox(const std::shared_ptr<BuildConfigStatus> &status);

    QString BuildChain(int chainId, const std::shared_ptr<BuildConfigStatus> &status);

    // tagOverride: force ONE exact tag on every emitted outbound
    // (route-<id> for a single-profile host-route target; wins over
    // the g-<id> rename). tagPrefix: force a per-member prefix instead
    // (route-<chainId>-<memberId> for a chain host-route target, so
    // each member gets its own outbound and the rule points at the
    // chain head tag the call returns). Both bypass the
    // already-global skip, so a route target always gets its own
    // outbound even if it is already global under another tag.
    QString BuildChainInternal(int chainId, const QList<std::shared_ptr<ProxyEntity>> &ents,
                               const std::shared_ptr<BuildConfigStatus> &status,
                               const QString &tagOverride = {},
                               const QString &tagPrefix = {});

    QString WriteVPNSingBoxConfig();

    QString WriteVPNLinuxScript(const QString &configPath);
} // namespace WaslaGui
