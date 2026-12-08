#include "backend.h"

#include <QDesktopServices>
#include <QRegularExpression>
#include <QUrlQuery>

Backend::Backend(QObject *parent) : QObject(parent) {
    connect(&m_process, &QProcess::readyReadStandardOutput, this, &Backend::processReadyRead);
    connect(&m_process, &QProcess::readyReadStandardError, this, &Backend::processReadyRead);
    connect(&m_process, &QProcess::started, this, &Backend::processStarted);
    connect(&m_process, &QProcess::errorOccurred, this, &Backend::processError);
    connect(&m_process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
            this, &Backend::processFinished);
}

void Backend::configure(const QString &baseUrl, const QString &caPath) {
    if (m_process.state() != QProcess::NotRunning) {
        setStatus(QStringLiteral("Finish the current operation before changing settings."));
        return;
    }
    const QUrl url(baseUrl.trimmed());
    const bool valid = url.isValid() && url.scheme() == QStringLiteral("https") &&
                       !url.host().isEmpty() && url.userInfo().isEmpty() &&
                       url.query().isEmpty() && url.fragment().isEmpty() &&
                       (url.path().isEmpty() || url.path() == QStringLiteral("/"));
    if (!valid || caPath.trimmed().isEmpty()) {
        m_baseUrl.clear();
        m_caPath.clear();
        setStatus(QStringLiteral("Enter an HTTPS authority and a CA file path."));
        return;
    }
    m_baseUrl = url.toString(QUrl::FullyEncoded);
    if (m_baseUrl.endsWith('/')) m_baseUrl.chop(1);
    m_caPath = caPath.trimmed();
    setStatus(QStringLiteral("Server and CA configured."));
}

void Backend::setStatus(const QString &value) {
    if (m_status == value) return;
    m_status = value;
    emit statusChanged();
}
void Backend::setBrowserStatus(const QString &value) {
    if (m_browserStatus == value) return;
    m_browserStatus = value;
    emit browserStatusChanged();
}
void Backend::setBrowserUrl(const QString &value) {
    if (m_browserUrl == value) return;
    m_browserUrl = value;
    emit browserUrlChanged();
}

QString Backend::proxyAddress() const {
    const QUrl url(m_baseUrl);
    const QString host = url.host().contains(':') ? QStringLiteral("[%1]").arg(url.host()) : url.host();
    return host + QStringLiteral(":%1").arg(url.port(443));
}

bool Backend::startCommand(const QStringList &arguments, const QString &action) {
    if (m_baseUrl.isEmpty() || (action == QStringLiteral("Login") && m_caPath.isEmpty())) {
        setStatus(action == QStringLiteral("Login")
                      ? QStringLiteral("Configure an HTTPS server and CA file first.")
                      : QStringLiteral("Configure an HTTPS server first."));
        return false;
    }
    if (m_process.state() != QProcess::NotRunning) {
        setStatus(QStringLiteral("Another pathward operation is running."));
        return false;
    }
    m_action = action;
    m_stdoutBuffer.clear();
    m_errorBuffer.clear();
    setBrowserStatus(QString());
    setBrowserUrl(QString());
    m_process.start(QStringLiteral("pathward"), arguments);
    return true;
}

void Backend::login(const QString &profile, const QString &identifier) {
    if (m_process.state() != QProcess::NotRunning) {
        setStatus(QStringLiteral("Another pathward operation is running."));
        return;
    }
    const QString cluster = profile.trimmed();
    const bool valid = !cluster.isEmpty() && cluster.size() <= 64 &&
                       !cluster.contains(QStringLiteral("..")) && !cluster.contains('/') &&
                       !cluster.contains('\\') &&
                       QRegularExpression(QStringLiteral("^[A-Za-z0-9][A-Za-z0-9._-]*$")).match(cluster).hasMatch();
    if (!valid) {
        setStatus(QStringLiteral("Profile must be a simple cluster name."));
        return;
    }
    m_profile = cluster;
    emit profileChanged();
    m_loggedIn = false;
    emit loggedInChanged();
    QStringList args{QStringLiteral("--proxy-addr"), proxyAddress(), QStringLiteral("--cluster"), cluster,
                     QStringLiteral("login"), QStringLiteral("--browser"), QStringLiteral("--ca"), m_caPath};
    if (!identifier.trimmed().isEmpty()) args << QStringLiteral("--identifier") << identifier.trimmed();
    startCommand(args, QStringLiteral("Login"));
}

void Backend::logout(const QString &profile) {
    const QString cluster = profile.trimmed();
    if (cluster.isEmpty()) {
        setStatus(QStringLiteral("Select a profile before logging out."));
        return;
    }
    startCommand({QStringLiteral("--proxy-addr"), proxyAddress(), QStringLiteral("--cluster"), cluster,
                  QStringLiteral("logout")}, QStringLiteral("Logout"));
}

void Backend::profileCleanup(const QString &profile) {
    const QString cluster = profile.trimmed();
    if (cluster.isEmpty()) {
        setStatus(QStringLiteral("Select a profile before cleaning it up."));
        return;
    }
    startCommand({QStringLiteral("--proxy-addr"), proxyAddress(), QStringLiteral("--cluster"), cluster,
                  QStringLiteral("profile"), QStringLiteral("cleanup")}, QStringLiteral("Profile cleanup"));
}

void Backend::reviewAction(const QString &requestId) {
    static const QRegularExpression valid(QStringLiteral("\\Aa1\\.[a-f0-9]{64}\\z"));
    if (m_baseUrl.isEmpty() || !valid.match(requestId).hasMatch()) {
        setStatus(tr("Configure the server and enter a valid action request ID."));
        return;
    }
    QUrl url(m_baseUrl);
    url.setPath(QStringLiteral("/web/review/action"));
    QUrlQuery query;
    query.addQueryItem(QStringLiteral("id"), requestId);
    url.setQuery(query);
    if (!trustedBrowserUrl(url) || !url.userInfo().isEmpty() ||
        !url.fragment().isEmpty() || QUrlQuery(url).queryItems().size() != 1) {
        setStatus(tr("The review link did not match the configured server."));
        return;
    }
    if (!QDesktopServices::openUrl(url)) {
        setStatus(tr("Could not open the approval page. Check that a browser is installed."));
        return;
    }
    setStatus(tr("Review page opened in the browser."));
}

bool Backend::trustedBrowserUrl(const QUrl &url) const {
    const QUrl authority(m_baseUrl);
    return url.isValid() && url.scheme() == QStringLiteral("https") &&
           url.host().compare(authority.host(), Qt::CaseInsensitive) == 0 &&
           url.port(443) == authority.port(443);
}

void Backend::processReadyRead() {
    m_stdoutBuffer += QString::fromUtf8(m_process.readAllStandardOutput());
    m_errorBuffer += QString::fromUtf8(m_process.readAllStandardError());
    constexpr qsizetype maxErrorBytes = 8192;
    if (m_errorBuffer.size() > maxErrorBytes)
        m_errorBuffer.remove(0, m_errorBuffer.size() - maxErrorBytes);
    int newline = -1;
    while ((newline = m_stdoutBuffer.indexOf('\n')) >= 0) {
        const QString line = m_stdoutBuffer.left(newline).trimmed();
        m_stdoutBuffer.remove(0, newline + 1);
        inspectOutputLine(line);
    }
}

void Backend::inspectOutputLine(const QString &line) {
    if (m_action != QStringLiteral("Login") || !m_browserUrl.isEmpty()) return;
    const QUrl url(line);
    if (!url.isValid() || !trustedBrowserUrl(url) || !url.userInfo().isEmpty() ||
        !url.fragment().isEmpty()) return;
    const bool loginPath = url.path() == QStringLiteral("/web/login") ||
                           QRegularExpression(QStringLiteral("\\A/web/sso/[A-Za-z0-9._-]+/login\\z"))
                               .match(url.path()).hasMatch();
    if (!loginPath) return;
    const QUrlQuery query(url);
    const bool local = url.path() == QStringLiteral("/web/login") &&
                       query.queryItems().size() == 1;
    const bool named = url.path() != QStringLiteral("/web/login") &&
                       query.queryItems().size() == 1;
    const QString token = query.queryItemValue(local ? QStringLiteral("login_token")
                                                       : QStringLiteral("login_token_id"));
    static const QRegularExpression tokenPattern(QStringLiteral("\\A[a-f0-9]{64}\\z"));
    if ((!local && !named) || !tokenPattern.match(token).hasMatch()) return;
    const QString browserUrl = url.toString(QUrl::FullyEncoded);
    // Accept only the first valid handoff from this login subprocess.
    setBrowserUrl(browserUrl);
    if (!QDesktopServices::openUrl(url)) {
        setBrowserStatus(tr("Sign-in browser handoff failed. Copy the URL below to open it manually."));
        return;
    }
    setBrowserStatus(tr("Sign-in browser handoff opened."));
}

void Backend::processStarted() {
    setStatus(m_action + QStringLiteral(" in progress..."));
}

void Backend::processError(QProcess::ProcessError error) {
    if (error == QProcess::FailedToStart) {
        setStatus(m_action + QStringLiteral(" could not start."));
        m_action.clear();
    }
}

void Backend::processFinished(int exitCode, QProcess::ExitStatus exitStatus) {
    processReadyRead();
    const QString action = m_action;
    m_action.clear();
    if (action.isEmpty()) return;
    if (exitStatus != QProcess::NormalExit || exitCode != 0) {
        const QString output = (m_stdoutBuffer + m_errorBuffer).toLower();
        if (output.contains(QStringLiteral("cancelled"))) {
            setStatus(action + QStringLiteral(" cancelled."));
        } else {
            setStatus(action + QStringLiteral(" failed (exit code %1).").arg(exitCode));
        }
        return;
    }
    if (action == QStringLiteral("Login")) {
        m_loggedIn = true;
        emit loggedInChanged();
        setStatus(tr("Login completed; credentials were issued."));
        return;
    } else if (action == QStringLiteral("Logout") || action == QStringLiteral("Profile cleanup")) {
        m_loggedIn = false;
        emit loggedInChanged();
        setStatus(tr("Local profile removed. Issued credentials and the identity-provider session were not revoked."));
        return;
    }
    setStatus(action + QStringLiteral(" completed."));
}
