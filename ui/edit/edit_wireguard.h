#pragma once

#include <QProcess>
#include <QWidget>
#include "profile_editor.h"

QT_BEGIN_NAMESPACE
namespace Ui {
    class EditWireGuard;
}
QT_END_NAMESPACE

class EditWireGuard : public QWidget, public ProfileEditor {
    Q_OBJECT

public:
    explicit EditWireGuard(QWidget *parent = nullptr);

    ~EditWireGuard() override;

    void onStart(std::shared_ptr<WaslaGui::ProxyEntity> _ent) override;

    bool onEnd() override;

private:
    // Resize the profile dialog to the content height after a
    // section toggle (same idiom as EditSSH: the dialog already has
    // the left scroll area, and sections start collapsed so the
    // dialog is short until the user opens one).
    void resizeDialogToContent();

    // The peer endpoint host/port in the Peer section mirror the
    // Address / Port fields at the top of the profile dialog (both
    // are the bean's serverAddress/serverPort, like OpenVPN's first
    // remote). Keep them in sync both ways; guarded so a programmatic
    // set does not echo back.
    void syncEndpointFromDialog();
    void syncEndpointToDialog();

    // WARP registration (Phase B): run `wasla_core warp-register`
    // via QProcess and fill the bean from its stdout JSON. The
    // process is async so the dialog never freezes while the API
    // answers; onRegisterFinished parses stdout on success and shows
    // the core's stderr on failure (including the 429 guidance).
    void runWarpRegister();
    void onWarpRegisterFinished(int exitCode, QProcess::ExitStatus exitStatus);
    // Status line for the WARP section: "Not registered", or
    // "Registered ✓ — Free/Plus" once warp_device_id is set.
    void refreshWarpStatus();

    Ui::EditWireGuard *ui;
    std::shared_ptr<WaslaGui::ProxyEntity> ent;
    bool m_syncingEndpoint = false;
    bool m_endpointSyncConnected = false;
    QProcess *m_warpProcess = nullptr;
};

