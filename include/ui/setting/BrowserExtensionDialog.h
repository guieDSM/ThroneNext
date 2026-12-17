#pragma once

#include <QDialog>
#include <functional>

class QLabel;
class QLineEdit;
class QPushButton;
class QTcpServer;

// Guided step-by-step setup wizard for loading the bundled Chromium extension
// (chrome-route-capture) into Chrome, Edge, Yandex Browser, or compatible browsers.
class BrowserExtensionDialog final : public QDialog {
    Q_OBJECT

public:
    explicit BrowserExtensionDialog(QWidget *parent = nullptr,
                                    bool captureAlreadyListening = false,
                                    std::function<void()> openQuickRouteCallback = {});

    static QString resolveExtensionDirectory();

private:
    void startConnectionProbe();
    void bindCopyFeedback(QPushButton *button, const QString &textToCopy, const QString &originalText);

    bool captureAlreadyListening_ = false;
    std::function<void()> openQuickRoute_;
    QString extensionDir_;
    QLabel *statusLabel_ = nullptr;
    QLineEdit *pathEdit_ = nullptr;
    QTcpServer *probeServer_ = nullptr;
};
