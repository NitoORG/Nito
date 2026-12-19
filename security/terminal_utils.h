#pragma once
#include <QChar>
#include <QString>
#include <QStringList>
#include <functional>
#include "profile.h"
#include "trusted_servers.h"
class QProcessEnvironment;

struct SshCommand {
    QStringList arguments;
    TrustedServers::File knownHosts;
};
QString systemSshProgram();
bool canBuildSshCommand(const Profile &p);
SshCommand buildSshCommand(const Profile &p);
void prepareSshIdentity(QStringList &arguments, QProcessEnvironment &environment, const std::function<bool()> &preflight = {});
QString buildReleaseCommand(const QString &stamp);
SshCommand buildManagedTerminalCommand(const Profile &p, const QString &directory={}, const QString &script={}, const QString &controlPath={}, const QString &cwdNonce={});
SshCommand buildTerminalMasterCommand(const Profile &p, const QString &controlPath);
QStringList buildSshControlCheckCommand(const Profile &p, const QString &controlPath);
QString shellQuoteArg(const QString &a);
SshCommand buildPortForwardCommand(const Profile &p, const PortForward &forward, const QString &controlPath = {});
SshCommand buildDatabaseForward(const Profile &, const PortForward &, const QString &controlPath, const QString &remoteHost);
