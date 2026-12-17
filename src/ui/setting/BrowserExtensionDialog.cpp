#include "include/ui/setting/BrowserExtensionDialog.h"

#include <QApplication>
#include <QClipboard>
#include <QDesktopServices>
#include <QDir>
#include <QFileInfo>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHostAddress>
#include <QLabel>
#include <QLineEdit>
#include <QPointer>
#include <QPushButton>
#include <QRegularExpression>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTimer>
#include <QUrl>
#include <QVBoxLayout>

QString BrowserExtensionDialog::resolveExtensionDirectory() {
    const QString appDir = QApplication::applicationDirPath();
    const QStringList candidates{
        QDir(appDir).filePath(QStringLiteral("chrome-route-capture")),
        QDir(appDir).filePath(QStringLiteral("../chrome-route-capture")),
        QDir(appDir).filePath(QStringLiteral("../tools/chrome-route-capture")),
        QDir::current().filePath(QStringLiteral("chrome-route-capture")),
    };
    for (const QString &candidate : candidates) {
        const QDir dir(candidate);
        if (dir.exists() && QFileInfo::exists(dir.filePath(QStringLiteral("manifest.json")))) {
            return QDir::toNativeSeparators(dir.canonicalPath().isEmpty() ? dir.absolutePath() : dir.canonicalPath());
        }
    }
    return {};
}

BrowserExtensionDialog::BrowserExtensionDialog(QWidget *parent,
                                               bool captureAlreadyListening,
                                               std::function<void()> openQuickRouteCallback)
    : QDialog(parent),
      captureAlreadyListening_(captureAlreadyListening),
      openQuickRoute_(std::move(openQuickRouteCallback)) {
    setWindowTitle(tr("Расширение для браузера"));
    resize(650, 500);

    extensionDir_ = resolveExtensionDirectory();

    auto *outer = new QVBoxLayout(this);
    outer->setSpacing(10);

    auto *intro = new QLabel(
        tr("Локальное расширение помогает в один клик находить домены открытого сайта и внешнего плеера, "
           "которые не грузятся через VPN, и сразу передавать их в «Добавить исключение».\n"
           "Пароли, cookies, параметры URL и содержимое страниц никуда не отправляются."),
        this);
    intro->setWordWrap(true);
    outer->addWidget(intro);

    statusLabel_ = new QLabel(this);
    statusLabel_->setWordWrap(true);
    outer->addWidget(statusLabel_);

    // Step 1: Extension folder
    auto *step1 = new QGroupBox(tr("Шаг 1. Папка с расширением"), this);
    auto *step1Layout = new QVBoxLayout(step1);
    if (extensionDir_.isEmpty()) {
        auto *missingLabel = new QLabel(
            tr("Папка «chrome-route-capture» не найдена рядом с программой.\n"
               "Обновите Throne Next через установщик или архив релиза — расширение идёт в комплекте."),
            step1);
        missingLabel->setWordWrap(true);
        step1Layout->addWidget(missingLabel);
        auto *openAppDirBtn = new QPushButton(tr("Открыть папку программы"), step1);
        connect(openAppDirBtn, &QPushButton::clicked, this, [] {
            QDesktopServices::openUrl(QUrl::fromLocalFile(QApplication::applicationDirPath()));
        });
        step1Layout->addWidget(openAppDirBtn);
    } else {
        auto *pathRow = new QHBoxLayout();
        pathEdit_ = new QLineEdit(extensionDir_, step1);
        pathEdit_->setReadOnly(true);
        pathRow->addWidget(pathEdit_, 1);

        auto *copyPathBtn = new QPushButton(tr("Скопировать путь"), step1);
        bindCopyFeedback(copyPathBtn, extensionDir_, tr("Скопировать путь"));
        pathRow->addWidget(copyPathBtn);

        auto *openDirBtn = new QPushButton(tr("Открыть папку"), step1);
        connect(openDirBtn, &QPushButton::clicked, this, [this] {
            QDesktopServices::openUrl(QUrl::fromLocalFile(extensionDir_));
        });
        pathRow->addWidget(openDirBtn);
        step1Layout->addLayout(pathRow);
    }
    outer->addWidget(step1);

    // Step 2: Open browser extensions page & enable Developer mode
    auto *step2 = new QGroupBox(tr("Шаг 2. Откройте страницу расширений и включите «Режим разработчика»"), this);
    auto *step2Layout = new QVBoxLayout(step2);
    auto *step2Hint = new QLabel(
        tr("Нажмите кнопку для вашего браузера (адрес скопируется), вставьте его в адресную строку браузера "
           "(Ctrl+L → Ctrl+V → Enter) и включите переключатель «Режим разработчика» справа вверху:"),
        step2);
    step2Hint->setWordWrap(true);
    step2Layout->addWidget(step2Hint);

    auto *browserBtnRow = new QHBoxLayout();
    auto *chromeBtn = new QPushButton(tr("Chrome: chrome://extensions"), step2);
    auto *edgeBtn = new QPushButton(tr("Edge: edge://extensions"), step2);
    auto *yandexBtn = new QPushButton(tr("Яндекс: browser://extensions"), step2);
    bindCopyFeedback(chromeBtn, QStringLiteral("chrome://extensions"), tr("Chrome: chrome://extensions"));
    bindCopyFeedback(edgeBtn, QStringLiteral("edge://extensions"), tr("Edge: edge://extensions"));
    bindCopyFeedback(yandexBtn, QStringLiteral("browser://extensions"), tr("Яндекс: browser://extensions"));
    browserBtnRow->addWidget(chromeBtn);
    browserBtnRow->addWidget(edgeBtn);
    browserBtnRow->addWidget(yandexBtn);
    step2Layout->addLayout(browserBtnRow);
    outer->addWidget(step2);

    // Step 3: Load unpacked
    auto *step3 = new QGroupBox(tr("Шаг 3. Добавьте расширение в браузер"), this);
    auto *step3Layout = new QVBoxLayout(step3);
    auto *step3Hint = new QLabel(
        tr("1. Нажмите «Загрузить распакованное расширение» (Load unpacked), вставьте скопированный путь из Шага 1 "
           "и нажмите «Выбор папки» (или просто перетащите открытую папку из Шага 1 прямо на страницу расширений).\n"
           "2. Нажмите значок пазла рядом с адресной строкой браузера и закрепите «Throne: проверка маршрута вкладки»."),
        step3);
    step3Hint->setWordWrap(true);
    step3Layout->addWidget(step3Hint);
    outer->addWidget(step3);

    auto *footer = new QHBoxLayout();
    footer->addStretch();
    if (openQuickRoute_) {
        auto *openQuickBtn = new QPushButton(tr("Открыть «Добавить исключение»"), this);
        connect(openQuickBtn, &QPushButton::clicked, this, [this] {
            accept();
            if (openQuickRoute_) openQuickRoute_();
        });
        footer->addWidget(openQuickBtn);
    }
    auto *closeBtn = new QPushButton(tr("Закрыть"), this);
    closeBtn->setDefault(true);
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::accept);
    footer->addWidget(closeBtn);
    outer->addLayout(footer);

    startConnectionProbe();
}

void BrowserExtensionDialog::bindCopyFeedback(QPushButton *button, const QString &textToCopy, const QString &originalText) {
    QPointer<QPushButton> safeBtn(button);
    connect(button, &QPushButton::clicked, this, [safeBtn, textToCopy, originalText] {
        if (auto *cb = QApplication::clipboard()) {
            cb->setText(textToCopy);
        }
        if (!safeBtn) return;
        safeBtn->setText(tr("Скопировано!"));
        QTimer::singleShot(1800, safeBtn, [safeBtn, originalText] {
            if (safeBtn) safeBtn->setText(originalText);
        });
    });
}

void BrowserExtensionDialog::startConnectionProbe() {
    if (extensionDir_.isEmpty()) {
        statusLabel_->setText(tr("Статус: папка расширения не найдена."));
        return;
    }
    if (captureAlreadyListening_) {
        statusLabel_->setText(tr("Статус: расширение готово (канал захвата 127.0.0.1:18472 уже активен в окне исключений)."));
        return;
    }

    probeServer_ = new QTcpServer(this);
    if (!probeServer_->listen(QHostAddress::LocalHost, 18472)) {
        statusLabel_->setText(tr("Статус: папка расширения готова (127.0.0.1:18472 будет активен в окне «Добавить исключение»)."));
        return;
    }

    statusLabel_->setText(tr("Статус: папка найдена, локальный канал 127.0.0.1:18472 слушает (после установки можно нажать значок расширения в браузере для проверки)."));
    connect(probeServer_, &QTcpServer::newConnection, this, [this] {
        while (auto *socket = probeServer_->nextPendingConnection()) {
            auto buffer = std::make_shared<QByteArray>();
            auto replied = std::make_shared<bool>(false);
            QTimer::singleShot(5000, socket, [socket] { socket->disconnectFromHost(); });
            connect(socket, &QTcpSocket::readyRead, this, [this, socket, buffer, replied] {
                if (*replied) return;
                buffer->append(socket->readAll());
                const qsizetype split = buffer->indexOf("\r\n\r\n");
                if (split < 0) return;
                *replied = true;
                const QString headers = QString::fromLatin1(buffer->left(split));
                const bool isOptions = headers.startsWith(QStringLiteral("OPTIONS "));
                const QByteArray body = isOptions ? "" : "ok";
                socket->write("HTTP/1.1 " + QByteArray(isOptions ? "204 No Content" : "200 OK") +
                              "\r\nContent-Type: text/plain\r\nAccess-Control-Allow-Origin: *\r\n"
                              "Access-Control-Allow-Methods: POST, OPTIONS\r\n"
                              "Access-Control-Allow-Headers: content-type, x-throne-capture\r\n"
                              "Connection: close\r\nContent-Length: " + QByteArray::number(body.size()) +
                              "\r\n\r\n" + body);
                socket->disconnectFromHost();
                if (headers.contains(QStringLiteral("chrome-extension://"), Qt::CaseInsensitive)
                    || headers.contains(QStringLiteral("x-throne-capture: 1"), Qt::CaseInsensitive)) {
                    statusLabel_->setText(tr("Статус: связь с расширением проверена — браузер успешно подключился к Throne!"));
                }
            });
            connect(socket, &QTcpSocket::disconnected, socket, &QObject::deleteLater);
        }
    });
}
