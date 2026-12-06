#pragma once

#include "main/WaslaGui.hpp"
#include "db/traffic/TrafficData.hpp"
#include "fmt/AbstractBean.hpp"

namespace WaslaGui_fmt {
    class SocksHttpBean;

    class ShadowSocksBean;

    class VMessBean;

    class TrojanVLESSBean;

    class NaiveBean;

    class QUICBean;

    class CustomBean;

    class ChainBean;

    class SSHBean;

    class OpenVPNBean;

    class WireGuardBean;
}; // namespace WaslaGui_fmt

namespace WaslaGui {
    class ProxyEntity : public JsonStore {
    public:
        QString type;

        int id = -1;
        int gid = 0;
        int latency = 0;
        std::shared_ptr<WaslaGui_fmt::AbstractBean> bean;
        std::shared_ptr<WaslaGui_traffic::TrafficData> traffic_data = std::make_shared<WaslaGui_traffic::TrafficData>("");

        QString full_test_report;

        ProxyEntity(WaslaGui_fmt::AbstractBean *bean, const QString &type_);

        [[nodiscard]] QString DisplayLatency() const;

        [[nodiscard]] QColor DisplayLatencyColor() const;

        [[nodiscard]] WaslaGui_fmt::ChainBean *ChainBean() const {
            return (WaslaGui_fmt::ChainBean *) bean.get();
        };

        [[nodiscard]] WaslaGui_fmt::SocksHttpBean *SocksHTTPBean() const {
            return (WaslaGui_fmt::SocksHttpBean *) bean.get();
        };

        [[nodiscard]] WaslaGui_fmt::ShadowSocksBean *ShadowSocksBean() const {
            return (WaslaGui_fmt::ShadowSocksBean *) bean.get();
        };

        [[nodiscard]] WaslaGui_fmt::VMessBean *VMessBean() const {
            return (WaslaGui_fmt::VMessBean *) bean.get();
        };

        [[nodiscard]] WaslaGui_fmt::TrojanVLESSBean *TrojanVLESSBean() const {
            return (WaslaGui_fmt::TrojanVLESSBean *) bean.get();
        };

        [[nodiscard]] WaslaGui_fmt::NaiveBean *NaiveBean() const {
            return (WaslaGui_fmt::NaiveBean *) bean.get();
        };

        [[nodiscard]] WaslaGui_fmt::QUICBean *QUICBean() const {
            return (WaslaGui_fmt::QUICBean *) bean.get();
        };

        [[nodiscard]] WaslaGui_fmt::CustomBean *CustomBean() const {
            return (WaslaGui_fmt::CustomBean *) bean.get();
        };

        [[nodiscard]] WaslaGui_fmt::SSHBean *SSHBean() const {
            return (WaslaGui_fmt::SSHBean *) bean.get();
        };

        [[nodiscard]] WaslaGui_fmt::OpenVPNBean *OpenVPNBean() const {
            return (WaslaGui_fmt::OpenVPNBean *) bean.get();
        };

        [[nodiscard]] WaslaGui_fmt::WireGuardBean *WireGuardBean() const {
            return (WaslaGui_fmt::WireGuardBean *) bean.get();
        };
    };
} // namespace WaslaGui
