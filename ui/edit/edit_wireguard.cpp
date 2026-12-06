#include "edit_wireguard.h"
#include "ui_edit_wireguard.h"

#include "fmt/WireGuardBean.hpp"

// NOTE: do NOT include main/WaslaGui_Utils.hpp here — it has no
// include guard and is included exactly once via main/WaslaGui.hpp
// (ReadFileText comes through that chain).

#include <QApplication>
#include <QFile>
#include <QFileDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMessageBox>
#include <QMetaObject>
#include <QProcess>
#include <QRandomGenerator>
#include <QToolButton>

EditWireGuard::EditWireGuard(QWidget *parent) : QWidget(parent), ui(new Ui::EditWireGuard) {
    ui->setupUi(this);

    // Collapsible sections (same idiom as EditSSH/EditOpenVPN).
    // All three start collapsed (Jana: the dialog must not be too
    // tall) — each toggle resizes the dialog to its content.
    connect(ui->interface_section_toggle, &QToolButton::toggled, this, [=](bool checked) {
        ui->interface_section->setVisible(checked);
        ui->interface_section_toggle->setArrowType(checked ? Qt::DownArrow : Qt::RightArrow);
        resizeDialogToContent();
    });
    connect(ui->peer_section_toggle, &QToolButton::toggled, this, [=](bool checked) {
        ui->peer_section->setVisible(checked);
        ui->peer_section_toggle->setArrowType(checked ? Qt::DownArrow : Qt::RightArrow);
        resizeDialogToContent();
    });
    connect(ui->warp_section_toggle, &QToolButton::toggled, this, [=](bool checked) {
        ui->warp_section->setVisible(checked);
        ui->warp_section_toggle->setArrowType(checked ? Qt::DownArrow : Qt::RightArrow);
        resizeDialogToContent();
    });

    // Generate a fresh private key: a WireGuard private key is 32
    // random bytes, base64-encoded. Generated on this device, never
    // sent anywhere.
    connect(ui->generate_key_button, &QPushButton::clicked, this, [=] {
        QByteArray bytes(32, 0);
        auto *rng = QRandomGenerator::global();
        for (int i = 0; i < bytes.size(); i++) bytes[i] = (char) rng->generate();
        ui->private_key->setText(QString::fromUtf8(bytes.toBase64()));
    });

    // WARP registration (Phase B): one click = one fresh device.
    // Runs async (see runWarpRegister) so the dialog stays usable
    // while the API answers.
    connect(ui->warp_register_button, &QPushButton::clicked, this, [=] { runWarpRegister(); });

    // Peer endpoint <-> dialog top fields, two-way (connected in
    // onStart, once — onStart runs again after a .conf import).
    connect(ui->peer_endpoint_host, &QLineEdit::textChanged, this, [=](const QString &) { syncEndpointToDialog(); });
    connect(ui->peer_endpoint_port, QOverload<int>::of(&QSpinBox::valueChanged), this,
            [=](int) { syncEndpointToDialog(); });

    // Import a .conf file into this editor: parse it and refill the
    // fields; warnings are shown, a file that cannot be a WireGuard
    // profile is rejected with the reason.
    connect(ui->import_conf_button, &QPushButton::clicked, this, [=] {
        auto fn = QFileDialog::getOpenFileName(get_edit_dialog(), tr("Import WireGuard profile"), QDir::homePath(),
                                               tr("WireGuard profiles (*.conf);;All files (*)"), nullptr,
                                               QFileDialog::Option::ReadOnly);
        if (fn.isEmpty()) return;
        auto text = ReadFileText(fn);
        if (text.isEmpty()) {
            QMessageBox::warning(this, tr("Import WireGuard profile"), tr("Could not read %1").arg(fn));
            return;
        }
        WaslaGui_fmt::WireGuardBean parsed;
        QStringList warnings;
        if (!parsed.TryParseWgText(text, &warnings)) {
            QMessageBox::warning(this, tr("Import WireGuard profile"),
                                 warnings.isEmpty() ? tr("Not a WireGuard profile") : warnings.join("\n"));
            return;
        }
        auto bean = this->ent->WireGuardBean();
        bean->private_key = parsed.private_key;
        bean->addresses = parsed.addresses;
        bean->dns = parsed.dns;
        bean->mtu = parsed.mtu;
        bean->public_key = parsed.public_key;
        bean->preshared_key = parsed.preshared_key;
        bean->allowed_ips = parsed.allowed_ips;
        bean->persistent_keepalive = parsed.persistent_keepalive;
        bean->reserved_base64 = parsed.reserved_base64;
        bean->serverAddress = parsed.serverAddress;
        bean->serverPort = parsed.serverPort;
        onStart(this->ent);
        if (!warnings.isEmpty()) {
            QMessageBox::information(this, tr("Import WireGuard profile"), warnings.join("\n"));
        }
    });
}

EditWireGuard::~EditWireGuard() {
    delete ui;
}

void EditWireGuard::resizeDialogToContent() {
    if (!get_edit_dialog) return;
    auto *dlg = get_edit_dialog();
    if (!dlg) return;
    QMetaObject::invokeMethod(dlg, "resizeToContent", Qt::DirectConnection);
}

void EditWireGuard::syncEndpointFromDialog() {
    if (m_syncingEndpoint || !get_edit_dialog) return;
    auto *dlg = get_edit_dialog();
    if (!dlg) return;
    auto *address = dlg->findChild<QLineEdit *>("address");
    auto *port = dlg->findChild<QLineEdit *>("port");
    if (address == nullptr || port == nullptr) return;
    m_syncingEndpoint = true;
    ui->peer_endpoint_host->setText(address->text());
    ui->peer_endpoint_port->setValue(port->text().toInt());
    m_syncingEndpoint = false;
}

void EditWireGuard::syncEndpointToDialog() {
    if (m_syncingEndpoint || !get_edit_dialog) return;
    auto *dlg = get_edit_dialog();
    if (!dlg) return;
    auto *address = dlg->findChild<QLineEdit *>("address");
    auto *port = dlg->findChild<QLineEdit *>("port");
    if (address == nullptr || port == nullptr) return;
    m_syncingEndpoint = true;
    address->setText(ui->peer_endpoint_host->text());
    port->setText(QString::number(ui->peer_endpoint_port->value()));
    m_syncingEndpoint = false;
}

void EditWireGuard::refreshWarpStatus() {
    auto bean = this->ent->WireGuardBean();
    if (!bean->warp_device_id.isEmpty()) {
        auto type = bean->warp_account_type.toLower();
        auto label = (type == "plus" || type == "unlimited") ? tr("Plus") : tr("Free");
        ui->warp_status->setText(tr("Registered \u2713 \u2014 %1").arg(label));
        ui->warp_register_button->setText(tr("Re-register with Cloudflare"));
    } else {
        ui->warp_status->setText(tr("Not registered"));
        ui->warp_register_button->setText(tr("Register with Cloudflare"));
    }
}

void EditWireGuard::runWarpRegister() {
    if (m_warpProcess != nullptr) return; // already registering
    // The core binary sits next to the GUI binary (same path as
    // ui/mainwindow.cpp:391); ".exe" on Windows.
    auto corePath = QApplication::applicationDirPath() + "/wasla_core";
    if (!QFile::exists(corePath)) corePath += ".exe";
    if (!QFile::exists(corePath)) {
        QMessageBox::warning(this, tr("Register with Cloudflare"),
                             tr("wasla_core was not found next to the app (%1)").arg(corePath));
        return;
    }
    QStringList args{"warp-register"};
    // A license key is ALWAYS bound to the fresh registration, before
    // the device ever connects (the Cloudflare-side WARP+ bug:
    // binding a key to an already-connected account does not work).
    auto license = ui->warp_license_key->text().trimmed();
    if (!license.isEmpty()) args << "--license-key" << license;

    m_warpProcess = new QProcess(this);
    connect(m_warpProcess, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished), this,
            [=](int exitCode, QProcess::ExitStatus exitStatus) { onWarpRegisterFinished(exitCode, exitStatus); });
    ui->warp_register_button->setEnabled(false);
    ui->warp_status->setText(tr("Registering\u2026"));
    m_warpProcess->start(corePath, args);
    if (!m_warpProcess->waitForStarted(5000)) {
        auto *proc = m_warpProcess;
        m_warpProcess = nullptr;
        ui->warp_register_button->setEnabled(true);
        refreshWarpStatus();
        QMessageBox::warning(this, tr("Register with Cloudflare"),
                             tr("Could not start wasla_core: %1").arg(proc->errorString()));
        proc->deleteLater();
    }
}

void EditWireGuard::onWarpRegisterFinished(int exitCode, QProcess::ExitStatus exitStatus) {
    auto *proc = m_warpProcess;
    m_warpProcess = nullptr;
    ui->warp_register_button->setEnabled(true);
    if (proc == nullptr) return;
    auto stdoutData = proc->readAllStandardOutput();
    auto stderrText = QString::fromUtf8(proc->readAllStandardError()).trimmed();
    proc->deleteLater();

    if (exitStatus != QProcess::NormalExit || exitCode != 0) {
        // Show the core's stderr in the editor: it names the likely
        // cause (429 rate-limit, or Cloudflare changed its API) and
        // the wgcf-import fallback — a generic failure would hide it.
        refreshWarpStatus();
        QMessageBox::warning(this, tr("Register with Cloudflare"),
                             stderrText.isEmpty() ? tr("Registration failed (wasla_core exited with code %1)").arg(exitCode)
                                                 : stderrText);
        return;
    }
    auto doc = QJsonDocument::fromJson(stdoutData);
    if (!doc.isObject()) {
        refreshWarpStatus();
        QMessageBox::warning(this, tr("Register with Cloudflare"),
                             tr("wasla_core returned unparsable output"));
        return;
    }
    auto obj = doc.object();
    auto bean = this->ent->WireGuardBean();
    // Fill the bean from the registration result (fresh keys every
    // run — re-registering replaces the device identity entirely).
    bean->private_key = obj["private_key"].toString();
    bean->public_key = obj["peer_public_key"].toString();
    QStringList addresses;
    for (const auto &v : obj["addresses"].toArray()) addresses << v.toString();
    bean->addresses = addresses.join("\n");
    bean->serverAddress = obj["endpoint_host"].toString();
    bean->serverPort = obj["endpoint_port"].toInt(2408);
    bean->reserved_base64 = obj["client_id"].toString();
    bean->warp_device_id = obj["device_id"].toString();
    bean->warp_token = obj["token"].toString();
    bean->warp_account_type = obj["account_type"].toString();
    bean->warp_license_key = ui->warp_license_key->text().trimmed();
    // wgcf-profile DNS: the tunnel carries 1.1.1.1 unless the user
    // already set a DNS value.
    if (bean->dns.isEmpty()) bean->dns = "1.1.1.1";
    if (bean->mtu <= 0) bean->mtu = 1280;
    if (bean->allowed_ips.isEmpty()) bean->allowed_ips = "0.0.0.0/0, ::/0";
    if (bean->persistent_keepalive <= 0) bean->persistent_keepalive = 25;
    onStart(this->ent);
    syncEndpointFromDialog();
    QMessageBox::information(this, tr("Register with Cloudflare"),
                             tr("Registered \u2014 %1. Save the profile to keep the new device.")
                                 .arg(bean->warp_account_type == "plus" ? tr("WARP+") : tr("free WARP")));
}

void EditWireGuard::onStart(std::shared_ptr<WaslaGui::ProxyEntity> _ent) {
    this->ent = _ent;
    auto bean = this->ent->WireGuardBean();

    ui->private_key->setText(bean->private_key);
    ui->addresses->setPlainText(bean->addresses);
    ui->dns->setText(bean->dns);
    ui->mtu->setValue(bean->mtu > 0 ? bean->mtu : 1280);

    ui->public_key->setText(bean->public_key);
    ui->peer_endpoint_host->setText(bean->serverAddress);
    ui->peer_endpoint_port->setValue(bean->serverPort > 0 ? bean->serverPort : 51820);
    ui->allowed_ips->setText(bean->allowed_ips);
    ui->persistent_keepalive->setValue(bean->persistent_keepalive);
    ui->preshared_key->setText(bean->preshared_key);
    ui->reserved_base64->setText(bean->reserved_base64);

    // WARP section (Phase B): the status reflects the stored
    // registration (if any), the license key round-trips, and the
    // Register button runs `wasla_core warp-register` — re-register
    // after a successful registration makes a fresh device.
    refreshWarpStatus();
    ui->warp_license_key->setText(bean->warp_license_key);

    if (!m_endpointSyncConnected && get_edit_dialog) {
        auto *dlg = get_edit_dialog();
        if (dlg != nullptr) {
            auto *address = dlg->findChild<QLineEdit *>("address");
            auto *port = dlg->findChild<QLineEdit *>("port");
            if (address != nullptr) {
                connect(address, &QLineEdit::textChanged, this, [=](const QString &) { syncEndpointFromDialog(); });
            }
            if (port != nullptr) {
                connect(port, &QLineEdit::textChanged, this, [=](const QString &) { syncEndpointFromDialog(); });
            }
            m_endpointSyncConnected = true;
        }
    }
}

bool EditWireGuard::onEnd() {
    auto bean = this->ent->WireGuardBean();

    bean->private_key = ui->private_key->text().trimmed();
    bean->addresses = ui->addresses->toPlainText().trimmed();
    bean->dns = ui->dns->text().trimmed();
    bean->mtu = ui->mtu->value();

    bean->public_key = ui->public_key->text().trimmed();
    // The dialog writes serverAddress/serverPort from its top
    // fields after onEnd — those are kept in sync with the Peer
    // section fields, so write the bean here too for consistency.
    bean->serverAddress = ui->peer_endpoint_host->text().trimmed();
    bean->serverPort = ui->peer_endpoint_port->value();
    bean->allowed_ips = ui->allowed_ips->text().trimmed();
    bean->persistent_keepalive = ui->persistent_keepalive->value();
    bean->preshared_key = ui->preshared_key->text().trimmed();
    bean->reserved_base64 = ui->reserved_base64->text().trimmed();

    bean->warp_license_key = ui->warp_license_key->text().trimmed();
    // warp_device_id / warp_token / warp_account_type have no UI
    // fields: onWarpRegisterFinished writes them straight to the
    // bean, and onEnd leaves them untouched, so saving without
    // registering never clears a stored device.
    return true;
}
