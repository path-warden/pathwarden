#pragma once

#include <QProcess>
#include <QUrl>

class Backend final : public QObject {
    Q_OBJECT
    Q_PROPERTY(QString profile READ profile NOTIFY profileChanged)
    Q_PROPERTY(bool loggedIn READ loggedIn NOTIFY loggedInChanged)
    Q_PROPERTY(QString status READ status NOTIFY statusChanged)

public:
    explicit Backend(QObject *parent = nullptr);
    QString profile() const { return m_profile; }
    bool loggedIn() const { return m_loggedIn; }
    QString status() const { return m_status; }

    Q_INVOKABLE void configure(const QString &baseUrl, const QString &caPath);
    Q_INVOKABLE void login(const QString &profile, const QString &identifier);
    Q_INVOKABLE void logout(const QString &profile);
    Q_INVOKABLE void profileCleanup(const QString &profile);
    Q_INVOKABLE void reviewAction(const QString &requestId);
signals:
    void profileChanged();
    void loggedInChanged();
    void statusChanged();
private slots:
    void processReadyRead();
    void processStarted();
    void processError(QProcess::ProcessError error);
    void processFinished(int exitCode, QProcess::ExitStatus exitStatus);
private:
    void setStatus(const QString &value);
    bool startCommand(const QStringList &arguments, const QString &action);
    QString proxyAddress() const;
    bool trustedBrowserUrl(const QUrl &url) const;
    void inspectOutputLine(const QString &line);
    QString m_baseUrl;
    QString m_caPath;
    QString m_profile;
    QString m_status;
    QString m_stdoutBuffer;
    QString m_action;
    bool m_loggedIn = false;
    QProcess m_process;
};
