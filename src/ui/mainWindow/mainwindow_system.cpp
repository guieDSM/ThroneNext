#include "include/ui/mainwindow.h"
#include "NkrVersion.h"

#include <QApplication>
#include <QCryptographicHash>
#include <QDesktopServices>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMessageBox>
#include <QProcess>
#include <QPushButton>
#include <QSaveFile>
#include <QThread>
#include <QUuid>

#include "3rdparty/qv2ray/v2/proxy/QvProxyConfigurator.hpp"
#include "include/configs/sub/SubscriptionHwidPolicy.hpp"
#include "include/global/HTTPRequestHelper.hpp"
#include "include/global/Logger.hpp"
#include "include/sys/Process.hpp"
#include "include/ui/mainWindow/MainWindowInternal.h"

#include "include/ui/group/dialog_manage_groups.h"
#include "include/ui/setting/dialog_basic_settings.h"
#include "include/ui/setting/dialog_hotkey.h"
#include "include/ui/setting/dialog_manage_routes.h"
#include "include/ui/setting/dialog_otp_manager.h"
#include "include/ui/setting/dialog_preset_settings.h"
#include "include/ui/setting/dialog_vpn_settings.h"

#ifdef Q_OS_WIN
#include "3rdparty/WinCommander.hpp"
#include "include/sys/windows/WinVersion.h"
#endif
#ifdef Q_OS_LINUX
#include "include/sys/linux/LinuxCap.h"
#endif
#ifdef Q_OS_MACOS
#include "include/sys/macos/MacOS.h"
#endif

qint64 MainWindow::GetCorePid() {
    QMutexLocker lock(&coreProcessMutex);
    return core_process ? core_process->processId() : 0;
}

QString MainWindow::GetRunningConfigName() {
    auto ent = running;
    if (ent == nullptr || ent->outbound == nullptr) return {};
    return ent->outbound->DisplayTypeAndName();
}

void MainWindow::on_menu_basic_settings_triggered() {
    USE_DIALOG(DialogBasicSettings)
}

void MainWindow::on_menu_manage_groups_triggered() {
    USE_DIALOG(DialogManageGroups)
}

void MainWindow::on_menu_routing_settings_triggered() {
    if (dialog_is_using) return;
    dialog_is_using = true;
    auto dialog = new DialogManageRoutes(this);
    connect(dialog, &QDialog::finished, this, [=,this] {
        dialog->deleteLater();
        dialog_is_using = false;
    });
    dialog->show();
}

void MainWindow::on_menu_vpn_settings_triggered() {
    USE_DIALOG(DialogVPNSettings)
}

void MainWindow::on_menu_preset_settings_triggered() {
    USE_DIALOG(DialogPresetSettings)
}

void MainWindow::on_menu_otp_manager_triggered() {
    USE_DIALOG(DialogOtpManager)
}

void MainWindow::on_menu_hotkey_settings_triggered() {
    if (dialog_is_using) return;
    dialog_is_using = true;
    auto dialog = new DialogHotkey(this, getActionsForShortcut());
    connect(dialog, &QDialog::finished, this, [=,this]
    {
        dialog->deleteLater();
        dialog_is_using = false;
    });
    dialog->show();
}

void MainWindow::on_commitDataRequest() {
    qDebug() << "Start of data save";

    auto* settings = Configs::dataManager->settingsRepo.get();

    settings->mainWindowGeometry = this->saveGeometry().toBase64(QByteArray::Base64Encoding);
    if (!isMaximized()) {
        auto news = QString("%1x%2").arg(size().width()).arg(size().height());
        if (settings->mw_size != news) settings->mw_size = news;
    }
    settings->splitter_state = ui->splitter->saveState().toBase64();

    // Backstop for the eager writes in set_spmode_*/UpdateStartedId: this only runs on a
    // graceful exit, so it must never be the sole place the remembered state is recorded.
    if (settings->remember_enable && settings->started_id >= 0) settings->remember_id = settings->started_id;
    settings->remember_system_proxy = settings->spmode_system_proxy;
    settings->remember_tun = settings->spmode_vpn;

    settings->Save();
    qDebug() << "End of data save";
}

void MainWindow::prepare_exit()
{
    qDebug() << "prepare for exit...";
    mu_exit.lock();
    if (Configs::dataManager->settingsRepo->prepare_exit)
    {
        qDebug() << "prepare exit had already succeeded, ignoring...";
        mu_exit.unlock();
        return;
    }
    Configs::dataManager->settingsRepo->prepare_exit = true;
    const bool safeCanary =
        Configs::dataManager->settingsRepo->flag_safe_canary;
    if (safeCanary) {
        LOG_INFO("prepare_exit started in safe canary mode; network teardown is skipped");
    } else {
        LOG_INFO("prepare_exit started, tearing down proxy/tun/core");
    }
    //
    if (!safeCanary
        && Configs::dataManager->settingsRepo->system_dns_set)
        set_system_dns(false, false);
    if (!safeCanary) {
        RegisterHiddenMenuShortcuts(true);
        RegisterHotkey(true);
    }
    //
    on_commitDataRequest();
    //
    Configs::dataManager->settingsRepo->noSave = true; // don't change Configs::dataManager->settingsRepo after this line
    if (!safeCanary) profile_stop(false, true);

    if (!safeCanary) {
        runOnThread([=, this]()
        {
            if (core_process) core_process->Kill();
        }, DS_cores, true);
    }
    HideWindow(this);
    tray->hide();

    mu_exit.unlock();
    qDebug() << "prepare exit done!";
}

void MainWindow::on_menu_exit_triggered() {
    prepare_exit();
    //
    if (exit_reason == ExitReason::RunUpdater) {
        QDir::setCurrent(QApplication::applicationDirPath());
#ifdef Q_OS_WIN
        QFile::copy("./updater.exe", "./updater.old");
        QProcess::startDetached("./updater.old", QStringList{});
#else
        QProcess::startDetached("./updater", QStringList{});
#endif
    } else if (exit_reason == ExitReason::Restart || exit_reason == ExitReason::RestartWithTun || exit_reason == ExitReason::RestartWithDns) {
        QDir::setCurrent(QApplication::applicationDirPath());

        auto arguments = Configs::dataManager->settingsRepo->argv;
        if (arguments.length() > 0) {
            arguments.removeFirst();
            arguments.removeAll("-tray");
            arguments.removeAll("-flag_restart_tun_on");
            arguments.removeAll("-flag_restart_dns_set");
        }
        auto program = QApplication::applicationFilePath();

        if (exit_reason == ExitReason::RestartWithTun || exit_reason == ExitReason::RestartWithDns) {
            if (exit_reason == ExitReason::RestartWithTun) arguments << "-flag_restart_tun_on";
            if (exit_reason == ExitReason::RestartWithDns) arguments << "-flag_restart_dns_set";
#ifdef Q_OS_WIN
            WinCommander::runProcessElevated(program, arguments, "", 1, false);
#else
            QProcess::startDetached(program, arguments);
#endif
        } else {
            QProcess::startDetached(program, arguments);
        }
    }
    QCoreApplication::quit();
}

void MainWindow::toggle_system_proxy() {
    auto currentState = Configs::dataManager->settingsRepo->spmode_system_proxy;
    if (currentState) {
        set_spmode_system_proxy(false);
    } else {
        set_spmode_system_proxy(true);
    }
}

bool MainWindow::get_elevated_permissions(ExitReason reason) {
    if (Configs::dataManager->settingsRepo->flag_safe_canary) {
        Q_UNUSED(reason)
        MW_show_log(tr("Safe canary blocks privilege requests"));
        return false;
    }
    if (Configs::dataManager->settingsRepo->disable_privilege_req)
    {
        MW_show_log(tr("User opted for no privilege req, some features may not work"));
        return true;
    }
    if (Configs::IsAdmin()) return true;
#ifdef Q_OS_LINUX
    if (!Linux_HavePkexec()) {
        MessageBoxWarning(software_name, "Please install \"pkexec\" first.");
        return false;
    }
    auto n = QMessageBox::warning(GetMessageBoxParent(), software_name, tr("Please give the core root privileges"), QMessageBox::Yes | QMessageBox::No);
    if (n == QMessageBox::Yes) {
        runOnNewThread([=,this]
        {
            auto chownArgs = QString("root:root " + Configs::FindCoreRealPath());
            auto ret = Linux_Run_Command("chown", chownArgs);
            if (ret != 0) {
                MW_show_log(QString("Failed to run chown %1 code is %2").arg(chownArgs).arg(ret));
            }
            auto chmodArgs = QString("u+s " + Configs::FindCoreRealPath());
            ret = Linux_Run_Command("chmod", chmodArgs);
            if (ret == 0) {
                StopVPNProcess();
            } else {
                MW_show_log(QString("Failed to run chmod %1").arg(chmodArgs));
            }
        });
        return false;
    }
#endif
#ifdef Q_OS_WIN
    auto n = QMessageBox::warning(GetMessageBoxParent(), software_name, tr("Please run Throne as admin"), QMessageBox::Yes | QMessageBox::No);
    if (n == QMessageBox::Yes) {
        this->exit_reason = reason;
        on_menu_exit_triggered();
    }
#endif

#ifdef Q_OS_MACOS
    if (Configs::isSetuidSet(Configs::FindCoreRealPath().toStdString()))
    {
        StopVPNProcess();
        return true;
    }
    auto n = QMessageBox::warning(GetMessageBoxParent(), software_name, tr("Please give the core root privileges"), QMessageBox::Yes | QMessageBox::No);
    if (n == QMessageBox::Yes)
    {
        auto Command = QString("sudo chown root:wheel '%1' && sudo chmod u+s '%1'").arg(Configs::FindCoreRealPath());
        auto ret = Mac_Run_Command(Command);
        if (ret == 0) {
            MessageBoxInfo(tr("Requesting permission"), tr("Please Enter your password in the opened terminal, then try again"));
            return false;
        } else {
            MW_show_log(QString("Failed to run %1 with %2").arg(Command).arg(ret));
            return false;
        }
    }
#endif
    return false;
}

bool MainWindow::set_system_proxy(bool enable) {
    if (Configs::dataManager->settingsRepo->flag_safe_canary) {
        Q_UNUSED(enable)
        MW_show_log(tr("Safe canary blocks system proxy changes"));
        return false;
    }
    if (enable) {
        auto socks_port = Configs::dataManager->settingsRepo->inbound_socks_port;
        return SetSystemProxy(socks_port, socks_port, Configs::dataManager->settingsRepo->proxy_scheme);
    }
    // WinINet/RAS writes can transiently fail while a connection is changing.
    // Retry before the owned local listener is stopped; the ownership journal
    // remains intact if all attempts fail and startup recovery will retry.
    for (int attempt = 0; attempt < 3; ++attempt) {
        if (ClearSystemProxy()) return true;
        if (attempt < 2) QThread::msleep(100);
    }
    return false;
}

void MainWindow::set_spmode_system_proxy(bool enable, bool save) {
    if (Configs::dataManager->settingsRepo->flag_safe_canary) {
        Q_UNUSED(enable)
        Q_UNUSED(save)
        Configs::dataManager->settingsRepo->spmode_system_proxy = false;
        ui->checkBox_SystemProxy->setChecked(false);
        MW_show_log(tr("Safe canary blocks system proxy mode"));
        return;
    }
    if (enable && Configs::dataManager->settingsRepo->disable_mixed_inbound) {
        runOnUiThread([=, this] {
           MessageBoxWarning("Invalid Operation", "Cannot set system proxy when mixed inbound is disabled.");
        });
        ui->checkBox_SystemProxy->setChecked(false);
        return;
    }
    bool proxyOperationSucceeded = true;
    if (enable) {
        if (running) proxyOperationSucceeded = set_system_proxy(true);
        if (!proxyOperationSucceeded) {
            enable = false;
            runOnUiThread([=, this] {
                MessageBoxWarning(
                    tr("System proxy was not enabled"),
                    tr("Windows proxy settings could not be changed safely. The previous settings were preserved."));
            });
        }
    } else {
        // Always recover owned proxy fields, even if the profile/core has
        // already disappeared and `running` is null.
        proxyOperationSucceeded = set_system_proxy(false);
        if (!proxyOperationSucceeded) {
            runOnUiThread([=, this] {
                MessageBoxWarning(
                    tr("System proxy recovery is incomplete"),
                    tr("Some Windows proxy settings could not be restored. Recovery data was kept and will be retried on the next start."));
            });
        }
        if (running && Configs::dataManager->settingsRepo->reset_proxy_on_disable_sp) {
            profile_start(running->id);
        }
    }

    Configs::dataManager->settingsRepo->spmode_system_proxy = enable;

    if (save) {
        Configs::dataManager->settingsRepo->remember_system_proxy = enable;
        Configs::dataManager->settingsRepo->Save();
    }

    refresh_status();
}

void MainWindow::set_spmode_vpn(bool enable, bool save) {
    if (Configs::dataManager->settingsRepo->flag_safe_canary) {
        Q_UNUSED(enable)
        Q_UNUSED(save)
        Configs::dataManager->settingsRepo->spmode_vpn = false;
        ui->checkBox_VPN->setChecked(false);
        MW_show_log(tr("Safe canary blocks TUN mode"));
        return;
    }
    if (enable == Configs::dataManager->settingsRepo->spmode_vpn) return;

    if (enable) {
        bool requestPermission = !Configs::IsAdmin();
        if (requestPermission) {
            if (!get_elevated_permissions()) {
                refresh_status();
                return;
            }
        }
    }

    if (save) {
        // Written here, after the elevation check, so a failed enable is not remembered.
        Configs::dataManager->settingsRepo->remember_tun = enable;
        Configs::dataManager->settingsRepo->Save();
    }

    Configs::dataManager->settingsRepo->spmode_vpn = enable;
    refresh_status();

    if (Configs::dataManager->settingsRepo->started_id >= 0) profile_start(Configs::dataManager->settingsRepo->started_id);
}

bool MainWindow::StopVPNProcess() {
    if (Configs::dataManager->settingsRepo->flag_safe_canary) {
        MW_show_log(tr("Safe canary blocks core process control"));
        return false;
    }
    runOnThread([=, this]
    {
        if (core_process) core_process->Kill();
    }, DS_cores, true);

    return true;
}

namespace {

// Helper functions for verified in-place self-update and version checking.
QString computeFileSha256Hex(const QString &filePath) {
    QFile f(filePath);
    if (!f.open(QIODevice::ReadOnly)) return {};
    QCryptographicHash hasher(QCryptographicHash::Sha256);
    QByteArray buffer;
    buffer.resize(262144);
    while (!f.atEnd()) {
        const qint64 n = f.read(buffer.data(), buffer.size());
        if (n < 0) return {};
        if (n > 0) hasher.addData(QByteArrayView(buffer.constData(), n));
    }
    return QString::fromLatin1(hasher.result().toHex());
}

bool canWriteToDirectory(const QString &dirPath) {
    const QString probe = dirPath + "/.throne_write_probe_" + QUuid::createUuid().toString(QUuid::Id128);
    QFile f(probe);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) return false;
    f.close();
    f.remove();
    return true;
}

#ifdef Q_OS_WIN
bool writeWindowsUpdateBundleAndLaunch(const QString &zipPath, const QString &expectedSha256, QString *errorOut) {
    const QString tempRoot = QDir::toNativeSeparators(QFileInfo(zipPath).absolutePath());
    const QString appDir = QDir::toNativeSeparators(QApplication::applicationDirPath());
    const QString launchExe = QDir::toNativeSeparators(QApplication::applicationFilePath());

    QStringList rawQtArgs = QCoreApplication::arguments();
    if (rawQtArgs.isEmpty()) rawQtArgs = Configs::dataManager->settingsRepo->argv;
    std::vector<std::string> candidateArgs;
    for (int i = 1; i < rawQtArgs.size(); ++i) {
        candidateArgs.push_back(rawQtArgs.at(i).toStdString());
    }
    const auto filteredArgs = Subscription::filterRestartArguments(candidateArgs);
    QJsonArray argsArray;
    for (const auto &arg : filteredArgs) {
        argsArray.append(QString::fromStdString(arg));
    }

    QJsonObject manifest{
        {"targetPid", static_cast<qint64>(QCoreApplication::applicationPid())},
        {"appDir", appDir},
        {"zipPath", QDir::toNativeSeparators(zipPath)},
        {"expectedSha256", expectedSha256.toLower()},
        {"launchExe", launchExe},
        {"launchArgs", argsArray},
        {"tempRoot", tempRoot},
    };

    const QString manifestPath = QDir(tempRoot).filePath("update-manifest.json");
    {
        QSaveFile mf(manifestPath);
        mf.setDirectWriteFallback(false);
        const QByteArray payload = QJsonDocument(manifest).toJson(QJsonDocument::Compact);
        if (!mf.open(QIODevice::WriteOnly) || mf.write(payload) != payload.size() || !mf.commit()) {
            if (errorOut) *errorOut = QObject::tr("Could not write update manifest.");
            return false;
        }
    }

    const QString scriptPath = QDir(tempRoot).filePath("apply-update.ps1");
    static const char kApplyScript[] = R"PS(
param([Parameter(Mandatory)][string]$ManifestPath)
$ErrorActionPreference = 'Stop'
$tempRoot = ''
try {
    Set-Location $env:TEMP
    $manifest = [System.IO.File]::ReadAllText($ManifestPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
    $tempRoot = [string]$manifest.tempRoot
    $appDir = [string]$manifest.appDir
    $zipPath = [string]$manifest.zipPath
    $expected = ([string]$manifest.expectedSha256).ToLowerInvariant()
    $launchExe = [string]$manifest.launchExe
    $targetPid = [int]$manifest.targetPid

    $deadline = (Get-Date).AddSeconds(20)
    while ((Get-Process -Id $targetPid -ErrorAction SilentlyContinue) -and ((Get-Date) -lt $deadline)) {
        Start-Sleep -Milliseconds 250
    }
    if (Get-Process -Id $targetPid -ErrorAction SilentlyContinue) {
        Stop-Process -Id $targetPid -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
    }
    $normApp = [IO.Path]::GetFullPath($appDir).TrimEnd('\') + '\'
    foreach ($proc in (Get-Process -Name 'Throne', 'ThroneCore' -ErrorAction SilentlyContinue)) {
        try {
            $pPath = $proc.Path
            if ($pPath -and $pPath.StartsWith($normApp, [StringComparison]::OrdinalIgnoreCase)) {
                Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
            }
        } catch {}
    }
    Start-Sleep -Milliseconds 400

    $actual = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "Update archive checksum mismatch: expected $expected, got $actual"
    }

    $extractDir = Join-Path $tempRoot 'extracted'
    if (Test-Path -LiteralPath $extractDir) { Remove-Item -LiteralPath $extractDir -Recurse -Force }
    Expand-Archive -LiteralPath $zipPath -DestinationPath $extractDir -Force

    $srcRoot = Join-Path $extractDir 'Throne'
    if (-not (Test-Path -LiteralPath (Join-Path $srcRoot 'Throne.exe'))) {
        $srcRoot = $extractDir
    }
    if (-not (Test-Path -LiteralPath (Join-Path $srcRoot 'Throne.exe'))) {
        throw 'Extracted update archive does not contain Throne.exe.'
    }

    $srcFiles = Get-ChildItem -LiteralPath $srcRoot -Recurse -File
    foreach ($file in $srcFiles) {
        $rel = $file.FullName.Substring($srcRoot.Length + 1)
        if ($rel -match '(?i)(^|\\)(config|data|logs|profiles)(\\|$)' -or $rel -match '(?i)\.(db|db-shm|db-wal|sqlite|log|bak)$') {
            continue
        }
        $dst = Join-Path $appDir $rel
        $dstParent = Split-Path -Path $dst -Parent
        if (-not (Test-Path -LiteralPath $dstParent)) {
            New-Item -ItemType Directory -Path $dstParent -Force | Out-Null
        }
        $fileExpected = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        for ($attempt = 0; $attempt -lt 15; $attempt++) {
            try {
                Copy-Item -LiteralPath $file.FullName -Destination $dst -Force -ErrorAction Stop
                break
            } catch {
                if ($attempt -eq 14) { throw }
                Start-Sleep -Milliseconds 400
            }
        }
        $fileActual = (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($fileActual -ne $fileExpected) {
            throw "Verification failed for updated file: $rel"
        }
    }

    $oldUpdater = Join-Path $appDir 'updater.old'
    if (Test-Path -LiteralPath $oldUpdater) {
        Remove-Item -LiteralPath $oldUpdater -Force -ErrorAction SilentlyContinue
    }

    $quotedArgs = @()
    foreach ($a in @($manifest.launchArgs)) {
        if ($null -ne $a) {
            $s = [string]$a
            $escaped = $s -replace '"', '\"'
            $quotedArgs += ('"' + $escaped + '"')
        }
    }
    if ($quotedArgs.Count -gt 0) {
        Start-Process -FilePath $launchExe -ArgumentList ($quotedArgs -join ' ') -WorkingDirectory $appDir
    } else {
        Start-Process -FilePath $launchExe -WorkingDirectory $appDir
    }
} catch {
    $errText = $_.Exception.Message
    try {
        Set-Content -LiteralPath (Join-Path $env:TEMP 'ThroneNext-updater-error.log') -Value $errText -Encoding UTF8
        $wsh = New-Object -ComObject WScript.Shell
        [void]$wsh.Popup("Throne Next update failed: $errText", 0, 'Throne Next Update Error', 16)
    } catch {}
    exit 1
} finally {
    if ($tempRoot -and (Test-Path -LiteralPath $tempRoot)) {
        $q = $tempRoot.Replace('"', '""')
        Start-Process -FilePath 'cmd.exe' -ArgumentList ('/c ping -n 3 127.0.0.1 >nul & rmdir /s /q "' + $q + '"') -WindowStyle Hidden
    }
}
)PS";
    {
        QSaveFile sf(scriptPath);
        sf.setDirectWriteFallback(false);
        const QByteArray payload(kApplyScript);
        if (!sf.open(QIODevice::WriteOnly) || sf.write(payload) != payload.size() || !sf.commit()) {
            if (errorOut) *errorOut = QObject::tr("Could not write updater script.");
            return false;
        }
    }

    const QStringList psArgs{
        "-NoProfile",
        "-WindowStyle",
        "Hidden",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        QDir::toNativeSeparators(scriptPath),
        "-ManifestPath",
        QDir::toNativeSeparators(manifestPath),
    };

    if (canWriteToDirectory(appDir)) {
        if (!QProcess::startDetached("powershell.exe", psArgs, QDir::tempPath())) {
            if (errorOut) *errorOut = QObject::tr("Could not start updater helper.");
            return false;
        }
        return true;
    }

    const uint rc = WinCommander::runProcessElevated(
        "powershell.exe", psArgs, QDir::tempPath(), WinCommander::SW_HIDE, false);
    if (rc == static_cast<uint>(-1)) {
        if (errorOut) *errorOut = QObject::tr("Administrator permission is required to update the application folder.");
        return false;
    }
    return true;
}
#endif

} // namespace

void MainWindow::showUpdateBanner(const PendingUpdateInfo &info) {
    const QString displayVersion = info.version.isEmpty() ? info.tag : info.version;
    const QString preTag = info.isPreRelease ? tr(" (Pre-release)") : QString();
    ui->label_update_banner->setText(tr("New version available: %1%2").arg(displayVersion, preTag));
    ui->btn_update_now->setEnabled(true);
    ui->btn_update_now->setText(info.downloadedPackagePath.isEmpty() ? tr("Update") : tr("Install update"));
    ui->updateBanner->show();
}

void MainWindow::hideUpdateBanner() {
    ui->updateBanner->hide();
}

void MainWindow::showUpdateDetailsDialog() {
    if (pendingUpdate.downloadUrl.isEmpty()) return;
    const auto info = pendingUpdate;
    const QString displayVersion = info.version.isEmpty()
        ? (info.tag.isEmpty() ? info.assetName : info.tag)
        : info.version;
    const QString preTag = info.isPreRelease ? tr(" (Pre-release)") : QString();
    const QString canAutoText = info.isInstaller
        ? tr("Installer package: %1").arg(info.assetName)
        : tr("In-place update package: %1").arg(info.assetName);

    QMessageBox box(QMessageBox::Question,
                    QObject::tr("Update") + preTag,
                    QObject::tr("Update found: %1\n%2\n\nRelease note:\n%3")
                        .arg(displayVersion, canAutoText, info.releaseNote),
                    QMessageBox::NoButton,
                    this);
    QAbstractButton *btnUpdate = nullptr;
#ifdef Q_OS_WIN
    const bool allowAutoUpdate = true;
#else
    const bool allowAutoUpdate = !Configs::dataManager->settingsRepo->flag_use_appdata
        && (QFile::exists(QApplication::applicationDirPath() + "/updater")
            || QFile::exists(QApplication::applicationDirPath() + "/updater.exe"))
        && !info.isInstaller;
#endif
    if (allowAutoUpdate) {
        btnUpdate = box.addButton(info.downloadedPackagePath.isEmpty() ? QObject::tr("Update") : tr("Install update"),
                                  QMessageBox::AcceptRole);
    }
    QAbstractButton *btnOpen = box.addButton(QObject::tr("Open in browser"), QMessageBox::ActionRole);
    box.addButton(QObject::tr("Close"), QMessageBox::RejectRole);
    box.exec();

    if (btnUpdate != nullptr && box.clickedButton() == btnUpdate) {
        startPendingUpdateDownload();
    } else if (box.clickedButton() == btnOpen && !info.releaseUrl.isEmpty()) {
        QDesktopServices::openUrl(QUrl(info.releaseUrl));
    }
}

void MainWindow::startPendingUpdateDownload() {
    if (pendingUpdate.downloadUrl.isEmpty()) return;
    const PendingUpdateInfo info = pendingUpdate;
    const QString displayVersion = info.version.isEmpty() ? info.tag : info.version;

#ifdef Q_OS_WIN
    auto promptAndApplyWindows = [this, displayVersion](const QString &pkgPath, const QString &shaHex, bool isInstaller) {
        const auto confirm = QMessageBox::question(
            this,
            QObject::tr("Update"),
            tr("Update %1 is downloaded and verified (SHA-256). Close Throne Next, install it now, and restart?")
                .arg(displayVersion));
        if (confirm != QMessageBox::Yes) return;
        if (isInstaller) {
            if (!QProcess::startDetached(QDir::toNativeSeparators(pkgPath), {})) {
                MessageBoxWarning(QObject::tr("Update"), tr("Could not launch downloaded installer."));
                return;
            }
            this->exit_reason = ExitReason::None;
            on_menu_exit_triggered();
            return;
        }
        QString launchErr;
        if (!writeWindowsUpdateBundleAndLaunch(pkgPath, shaHex, &launchErr)) {
            MessageBoxWarning(QObject::tr("Update"), launchErr);
            return;
        }
        this->exit_reason = ExitReason::None;
        on_menu_exit_triggered();
    };

    if (!info.downloadedPackagePath.isEmpty() && QFile::exists(info.downloadedPackagePath)
        && !info.downloadedSha256.isEmpty()
        && computeFileSha256Hex(info.downloadedPackagePath) == info.downloadedSha256) {
        promptAndApplyWindows(info.downloadedPackagePath, info.downloadedSha256, info.isInstaller);
        return;
    }
#else
    if (Configs::dataManager->settingsRepo->flag_use_appdata || info.isInstaller) {
        if (!info.releaseUrl.isEmpty()) QDesktopServices::openUrl(QUrl(info.releaseUrl));
        return;
    }
#endif

    ui->btn_update_now->setEnabled(false);
    ui->btn_update_now->setText(tr("Downloading..."));

    runOnNewThread([=, this] {
        if (!mu_download_update.tryLock()) {
            runOnUiThread([=, this] {
                if (ui->updateBanner->isVisible()) {
                    ui->btn_update_now->setEnabled(true);
                    ui->btn_update_now->setText(tr("Update"));
                }
                MessageBoxWarning(tr("Cannot start"), tr("Last download request has not finished yet"));
            });
            return;
        }

#ifdef Q_OS_WIN
        const QString tempRoot = QDir::tempPath() + "/ThroneNext-update-"
            + QUuid::createUuid().toString(QUuid::Id128).left(12);
        QDir().mkpath(tempRoot);
        const QString pkgPath = QDir(tempRoot).filePath(info.assetName);

        QString errorText;
        QString expectedSha;
        if (info.sha256Url.isEmpty()) {
            errorText = tr("Release is missing a SHA-256 checksum asset for %1.").arg(info.assetName);
        } else {
            const auto shaResp = NetworkRequestHelper::HttpGet(info.sha256Url, false, false, false);
            if (!shaResp.error.isEmpty()) {
                errorText = tr("Failed to download SHA-256 checksum: %1").arg(shaResp.error);
            } else {
                expectedSha = QString::fromStdString(
                    Subscription::parseSha256ChecksumLine(QString::fromUtf8(shaResp.data).toStdString()));
                if (expectedSha.isEmpty()) {
                    errorText = tr("Invalid SHA-256 checksum file format.");
                }
            }
        }

        if (errorText.isEmpty()) {
            errorText = NetworkRequestHelper::DownloadToPath(info.downloadUrl, pkgPath, info.assetName);
        }

        if (errorText.isEmpty()) {
            const QString actualSha = computeFileSha256Hex(pkgPath);
            if (actualSha.isEmpty() || actualSha != expectedSha) {
                errorText = tr("SHA-256 verification failed for %1.").arg(info.assetName);
            }
        }

        if (!errorText.isEmpty()) {
            QDir(tempRoot).removeRecursively();
        }
        mu_download_update.unlock();

        runOnUiThread([=, this] {
            if (!errorText.isEmpty()) {
                ui->btn_update_now->setEnabled(true);
                ui->btn_update_now->setText(tr("Update"));
                MessageBoxWarning(tr("Failed to download update assets"), errorText);
                return;
            }
            if (pendingUpdate.tag == info.tag && pendingUpdate.downloadUrl == info.downloadUrl) {
                pendingUpdate.downloadedPackagePath = pkgPath;
                pendingUpdate.downloadedSha256 = expectedSha;
            }
            ui->btn_update_now->setEnabled(true);
            ui->btn_update_now->setText(tr("Install update"));
            promptAndApplyWindows(pkgPath, expectedSha, info.isInstaller);
        });
#else
        const auto errors = NetworkRequestHelper::DownloadAsset(info.downloadUrl, "Throne.zip");
        mu_download_update.unlock();
        runOnUiThread([=, this] {
            ui->btn_update_now->setEnabled(true);
            ui->btn_update_now->setText(tr("Update"));
            if (errors.isEmpty()) {
                auto q = QMessageBox::question(this, QObject::tr("Update"),
                                               QObject::tr("Update is ready, restart to install?"));
                if (q == QMessageBox::StandardButton::Yes) {
                    this->exit_reason = ExitReason::RunUpdater;
                    on_menu_exit_triggered();
                }
            } else {
                MessageBoxWarning(tr("Failed to download update assets"), errors);
            }
        });
#endif
    });
}

void MainWindow::CheckUpdate(bool manual) {
    if (!mu_check_update.tryLock()) {
        if (manual) {
            runOnUiThread([this] {
                MessageBoxInfo(QObject::tr("Update"), tr("Update check is already in progress."));
            });
        }
        return;
    }

    struct UnlockGuard {
        QMutex &m;
        ~UnlockGuard() { m.unlock(); }
    } unlockGuard{mu_check_update};

    if (Configs::dataManager->settingsRepo->flag_safe_canary) {
        if (manual) MW_show_log(tr("Safe canary blocks update network requests"));
        return;
    }
    QString search;
#ifdef Q_OS_WIN
#  ifdef Q_PROCESSOR_ARM_64
    search = "windows-arm64";
#  else
#    ifdef Q_OS_WIN64
        if (WinVersion::IsBuildNumGreaterOrEqual(BuildNumber::Windows_10_1809))
            search = "windows64";
        else
            search = "windowslegacy64";
#    else
        search = "windows32";
#    endif
#  endif
#endif
#ifdef Q_OS_LINUX
#  ifdef Q_PROCESSOR_X86_64
    search = "linux-amd64";
#  else
    search = "linux-arm64";
#  endif
#endif
#ifdef Q_OS_MACOS
#  ifdef Q_PROCESSOR_X86_64
    search = "macos-amd64";
#  else
    search = "macos-arm64";
#  endif
#endif
    if (search.isEmpty()) {
        if (manual) {
            runOnUiThread([=,this] {
                MessageBoxWarning(QObject::tr("Update"), QObject::tr("Not official support platform"));
            });
        }
        return;
    }

    const bool allowBeta = Configs::dataManager->settingsRepo->allow_beta_update;
    const QString primaryUrl = allowBeta
        ? QStringLiteral("https://api.github.com/repos/guieDSM/ThroneNext/releases")
        : QStringLiteral("https://api.github.com/repos/guieDSM/ThroneNext/releases/latest");
    const QString fallbackUrl = QStringLiteral("https://api.github.com/repos/guieDSM/ThroneNext/releases");

    auto fetchGithubJson = [&](const QString &url) {
        auto r = NetworkRequestHelper::HttpGet(url, false, false, false);
        if (!r.error.isEmpty()) {
            const auto& settings = *Configs::dataManager->settingsRepo;
            if (settings.started_id >= 0 && (settings.spmode_vpn || settings.spmode_system_proxy || settings.net_use_proxy)) {
                MW_show_log(tr("Update check failed through VPN/proxy; retrying via clean direct network."));
                auto directResp = NetworkRequestHelper::HttpGet(url, false, false, false, true);
                if (directResp.error.isEmpty()) {
                    r = std::move(directResp);
                }
            }
        }
        return r;
    };

    auto resp = fetchGithubJson(primaryUrl);
    if (!allowBeta && !resp.error.isEmpty() && resp.error.contains("404", Qt::CaseInsensitive)) {
        resp = fetchGithubJson(fallbackUrl);
    }
    if (!resp.error.isEmpty()) {
        if (manual) {
            runOnUiThread([=,this] {
                MessageBoxWarning(QObject::tr("Update"), QObject::tr("Requesting update error: %1").arg(resp.error + "\n" + resp.data));
            });
        } else {
            MW_show_log(tr("Background update check failed: %1").arg(resp.error));
            // Retry in ~5 minutes rather than waiting a full 60-minute interval after a startup/network glitch.
            const qint64 retryAnchor = QDateTime::currentSecsSinceEpoch() - 55 * 60;
            runOnUiThread([retryAnchor] {
                if (Configs::dataManager && Configs::dataManager->settingsRepo) {
                    Configs::dataManager->settingsRepo->update_last_check = retryAnchor;
                    Configs::dataManager->settingsRepo->Save();
                }
            });
        }
        return;
    }

    PendingUpdateInfo found;

    QJsonArray array = QString2QJsonArray(resp.data);
    if (array.isEmpty()) {
        const auto singleRelease = QString2QJsonObject(resp.data);
        if (!singleRelease.isEmpty()) {
            array.append(singleRelease);
        }
    }
    for (const QJsonValue value : array) {
        QJsonObject release = value.toObject();
        if (release["draft"].toBool()) continue;
        const bool isPre = release["prerelease"].toBool();
        if (isPre && !allowBeta) continue;

        PendingUpdateInfo candidate;
        std::vector<Subscription::ReleaseAssetCandidate> candidates;
        for (const QJsonValue asset : release["assets"].toArray()) {
            const auto obj = asset.toObject();
            candidates.push_back({
                obj["name"].toString().toStdString(),
                obj["browser_download_url"].toString().toStdString(),
                false,
            });
        }
#ifdef Q_OS_WIN
        if (auto selected = Subscription::selectWindowsReleaseAsset(candidates, search.toStdString(), true)) {
            candidate.isPreRelease = isPre;
            candidate.tag = release["tag_name"].toString();
            candidate.version = candidate.tag.startsWith('v', Qt::CaseInsensitive) ? candidate.tag.mid(1) : candidate.tag;
            candidate.releaseUrl = release["html_url"].toString();
            candidate.releaseNote = release["body"].toString();
            candidate.assetName = QString::fromStdString(selected->name);
            candidate.downloadUrl = QString::fromStdString(selected->downloadUrl);
            candidate.sha256Url = QString::fromStdString(Subscription::selectWindowsSha256AssetUrl(candidates, selected->name));
            candidate.isInstaller = selected->isInstaller;
        }
#else
        for (const auto &c : candidates) {
            const QString assetName = QString::fromStdString(c.name);
            if (assetName.contains(search) && assetName.section('.', -1) == QString("zip")) {
                candidate.isPreRelease = isPre;
                candidate.tag = release["tag_name"].toString();
                candidate.version = candidate.tag.startsWith('v', Qt::CaseInsensitive) ? candidate.tag.mid(1) : candidate.tag;
                candidate.releaseUrl = release["html_url"].toString();
                candidate.releaseNote = release["body"].toString();
                candidate.assetName = assetName;
                candidate.downloadUrl = QString::fromStdString(c.downloadUrl);
                break;
            }
        }
#endif
        if (candidate.downloadUrl.isEmpty()) continue;
        if (found.downloadUrl.isEmpty()
            || Subscription::isBetterReleaseCandidate(
                candidate.tag.toStdString(), candidate.assetName.toStdString(),
                found.tag.toStdString(), found.assetName.toStdString())) {
            found = std::move(candidate);
        }
    }

    const QString currentVersion = QString(NKR_VERSION).trimmed();
    const qint64 checkedAt = QDateTime::currentSecsSinceEpoch();
    runOnUiThread([checkedAt] {
        if (Configs::dataManager && Configs::dataManager->settingsRepo) {
            Configs::dataManager->settingsRepo->update_last_check = checkedAt;
            Configs::dataManager->settingsRepo->Save();
        }
    });
    const bool hasNewer = !found.downloadUrl.isEmpty()
        && !currentVersion.isEmpty()
        && (Subscription::isNewerReleaseVersion(found.tag.toStdString(), currentVersion.toStdString())
            || Subscription::isNewerReleaseVersion(found.assetName.toStdString(), currentVersion.toStdString()));

    if (!hasNewer) {
        if (manual) {
            runOnUiThread([=,this] {
                MessageBoxInfo(QObject::tr("Update"), QObject::tr("No update"));
            });
        }
        return;
    }

    const QString skippedTag = Configs::dataManager->settingsRepo->skipped_update_version;
    if (!manual && !found.tag.isEmpty() && found.tag == skippedTag) {
        return;
    }

    runOnUiThread([=,this] {
        // Preserve an already verified local archive if the discovered tag matches.
        auto resolved = found;
        if (pendingUpdate.tag == resolved.tag && pendingUpdate.downloadUrl == resolved.downloadUrl
            && !pendingUpdate.downloadedPackagePath.isEmpty()) {
            resolved.downloadedPackagePath = pendingUpdate.downloadedPackagePath;
            resolved.downloadedSha256 = pendingUpdate.downloadedSha256;
        }
        pendingUpdate = resolved;
        if (manual && Configs::dataManager->settingsRepo->skipped_update_version == resolved.tag) {
            Configs::dataManager->settingsRepo->skipped_update_version.clear();
            Configs::dataManager->settingsRepo->Save();
        }
        showUpdateBanner(resolved);

        const QString displayVersion = resolved.version.isEmpty() ? resolved.tag : resolved.version;
        if (!manual && tray != nullptr && isHidden() && notifiedUpdateTag != resolved.tag) {
            notifiedUpdateTag = resolved.tag;
            tray->showMessage(
                tr("Throne Next Update"),
                tr("New version %1 is available. Open Throne Next to update.").arg(displayVersion),
                QSystemTrayIcon::Information,
                6000);
        }
        if (manual) {
            showUpdateDetailsDialog();
        }
    });
}
