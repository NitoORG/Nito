#include "postgresql/host.h"
#include "demo_session.h"
#include <QChar>
#include <QFile>
#include <QRegularExpression>
#include <QProcess>
#include <QProcessEnvironment>
#include <QString>
#include <QStringList>
#include <QStringLiteral>
#include "terminal_utils.h"
#include "ssh_keys.h"
#include "trusted_servers.h"
#include "network_transport.h"
#include <algorithm>
#include <optional>
#ifdef Q_OS_WIN
#include "profile_database.h"
#endif

void prepareSshIdentity(QStringList &arguments, QProcessEnvironment &environment, const std::function<bool()> &preflight) {
    NetworkTransport::prepareSsh(arguments,environment,preflight);
    environment.remove("SSH_AUTH_SOCK"); environment.remove("SSH_AGENT_PID"); environment.remove("SSH_SK_PROVIDER");
    for (qsizetype position = 1; position < arguments.size(); ++position) {
        if (arguments[position - 1] != "-o") continue;
        auto &argument = arguments[position];
        const auto prefix = QStringLiteral("UserKnownHostsFile=");
        if (!argument.startsWith(prefix) || argument == prefix + "${NITO_SSH_KNOWN_HOSTS_FILE}") continue;
        environment.insert("NITO_SSH_KNOWN_HOSTS_FILE", argument.mid(prefix.size()));
        argument = prefix + "${NITO_SSH_KNOWN_HOSTS_FILE}";
    }
    const auto index = arguments.indexOf("-i");
    if (index < 0 || index + 1 >= arguments.size()) return;
    const auto path = arguments[index + 1];
    if (!path.contains('%') && !path.contains("${")) return;
    environment.insert("NITO_SSH_IDENTITY_FILE", path);
    arguments[index] = "-o";
    arguments[index + 1] = "IdentityFile=${NITO_SSH_IDENTITY_FILE}";
}

namespace {
std::optional<QString> sshIdentity(const Profile &p) {
    if (p.keyfile.isEmpty()) return QString();
#ifdef Q_OS_WIN
    QString reason; auto identity = SshKeys::privateKeyPath(expandPath(p.keyfile), &reason);
    if (identity.isEmpty()) { ProfileDatabase::traceStep("ssh key not available", reason); return std::nullopt; }
#else
    auto identity = SshKeys::privateKeyPath(expandPath(p.keyfile));
    if (identity.isEmpty()) return std::nullopt;
#endif
    return identity;
}
SshCommand commandForProfile(const Profile &p, bool reuseOnly) {
    if (Demo::active() || !validProfileConnectionMode(p.connectionMode)) return {};
    const auto identity = reuseOnly ? std::optional<QString>(QString()) : sshIdentity(p);
    if (!identity) return {};
    const int port = p.port.toInt();
    const auto hostKeyAlias = TrustedServers::hostToken(p.host, port);
    if (hostKeyAlias.isEmpty()) return {};
    SshCommand result;
    if (!reuseOnly) {
        result.knownHosts = TrustedServers::prepareFile(p.host, port, nullptr, p.name);
        if (!result.knownHosts) return {};
    }
    const auto knownHosts = reuseOnly ? QProcess::nullDevice() : *result.knownHosts;
    QStringList cmd{ "ssh", "-p", p.port, "-o", "IgnoreUnknown=ForkAfterAuthentication", "-o", "IdentitiesOnly=yes",
                     "-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=3",
                     "-F", QProcess::nullDevice(), "-o", "IdentityAgent=none", "-o", "IdentityFile=none",
                     "-o", "CertificateFile=none", "-o", "HostbasedAuthentication=no",
                     "-o", "ForwardAgent=no", "-o", "AddKeysToAgent=no", "-o", "PKCS11Provider=none",
                     "-o", "UserKnownHostsFile=" + knownHosts, "-o", "GlobalKnownHostsFile=" + QProcess::nullDevice(),
                     "-o", "HostKeyAlias=" + hostKeyAlias,
                     "-o", reuseOnly ? "StrictHostKeyChecking=yes" : "StrictHostKeyChecking=ask", "-o", "CheckHostIP=no", "-o", "HashKnownHosts=no",
                     "-o", "UpdateHostKeys=no", "-o", "VerifyHostKeyDNS=no", "-o", "KnownHostsCommand=none" };
    cmd << "-o" << ("NitoConnectionMode=" + p.connectionMode);
    if (!identity->isEmpty())
        cmd << "-o" << "PreferredAuthentications=publickey" << "-o" << "PasswordAuthentication=no"
            << "-o" << "KbdInteractiveAuthentication=no" << "-i" << *identity;
    else
        cmd << "-o" << "PubkeyAuthentication=no" << "-o" << "PreferredAuthentications=keyboard-interactive,password";
    if (!p.password.isEmpty()) cmd << "-o" << "NumberOfPasswordPrompts=1";
    cmd << QString("%1@%2").arg(p.user, normalizeHostForSSH(p.host));
    result.arguments = std::move(cmd);
    return result;
}
}

bool canBuildSshCommand(const Profile &p) {
    return validProfileConnectionMode(p.connectionMode) && !TrustedServers::hostToken(p.host, p.port.toInt()).isEmpty()
        && sshIdentity(p).has_value();
}
SshCommand buildSshCommand(const Profile &p) { return commandForProfile(p, false); }

QString buildReleaseCommand(const QString &stamp) {
    static const QRegularExpression digest(QStringLiteral("\\A[0-9a-f]{64}\\z"));
    QFile file(QStringLiteral(":/server_updates_remote.py"));
    if (!digest.match(stamp).hasMatch() || !file.open(QIODevice::ReadOnly)) return {};
    const auto source = file.readAll();
    const auto start = source.indexOf("class ReleaseUpgrade:");
    const auto end = source.indexOf("class UpdateSystem(System):");
    if (start < 0 || end <= start) return {};
    const auto packed = QString::fromLatin1(qCompress(source.mid(start,end-start),9).mid(4).toBase64());
    const auto python = QStringLiteral("import base64,zlib,os,sys,stat,subprocess,re,hashlib,glob,json,tempfile\n"
        "exec(zlib.decompress(base64.b64decode('%1')))\n"
        "try: ReleaseUpgrade().run('%2')\n"
        "except (RuntimeError,OSError,ValueError,subprocess.SubprocessError) as e: sys.exit(str(e))").arg(packed,stamp);
    const auto run = QStringLiteral("if [ \"$(id -u)\" = 0 ]; then set --; elif command -v sudo >/dev/null; then set -- sudo --; else set -- doas; fi; "
        "for py in /usr/bin/python3 /usr/libexec/platform-python; do if [ -x \"$py\" ]; then "
        "\"$@\" \"$py\" -I -c %1; rc=$?; echo 'Press Enter to close'; read -r line; exit \"$rc\"; fi; done; exit 1").arg(shellQuoteArg(python));
    const auto launch = QStringLiteral("PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH; set -- /bin/sh -c %1; "
        "if command -v tmux >/dev/null; then exec tmux new-session -s nito-release \"$@\"; "
        "elif command -v screen >/dev/null; then exec screen -S nito-release \"$@\"; else exec \"$@\"; fi").arg(shellQuoteArg(run));
    return QStringLiteral("exec /bin/sh -c ") + shellQuoteArg(launch);
}

SshCommand buildManagedTerminalCommand(const Profile &p,const QString &directory,const QString &script,const QString &controlPath,const QString &cwdNonce) {
    if (p.sftpOnly) return {};
    if (!cwdNonce.isEmpty() && (cwdNonce.size() != 32 || !script.isEmpty()
        || !std::all_of(cwdNonce.cbegin(), cwdNonce.cend(), [](QChar c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }))) return {};
#ifndef Q_OS_WIN
    auto result = commandForProfile(p, !controlPath.isEmpty());
#else
    auto result = buildSshCommand(p);
#endif
    auto &command = result.arguments;
    if (command.isEmpty()) return {};
    const auto destination=command.takeLast();
#ifndef Q_OS_WIN
    command << "-o" << "ControlMaster=no" << "-S" << (controlPath.isEmpty() ? "none" : QString(controlPath).replace('%', "%%"))
            << "-o" << "ControlPersist=no";
    if (!controlPath.isEmpty()) command << "-o" << "ProxyCommand=false" << "-o" << "BatchMode=yes"
        << "-o" << "PasswordAuthentication=no" << "-o" << "KbdInteractiveAuthentication=no";
#else
    Q_UNUSED(controlPath);command << "-tt";
#endif
    command
            << "-o" << "ForkAfterAuthentication=no" << "-o" << "PermitLocalCommand=no" << destination;
    if(!directory.isEmpty() || !script.isEmpty() || !cwdNonce.isEmpty()) {

        command.insert(command.size()-1,"-t");
        command.insert(command.size()-1,"-o"); command.insert(command.size()-1,"RemoteCommand=none");
        const QString target = directory.isEmpty() ? QStringLiteral("\"$HOME\"") : shellQuoteArg(directory);
        QString action = script.isEmpty() ? QStringLiteral("exec \"${SHELL:-/bin/sh}\" -i")
            : "exec " + shellQuoteArg(script);
        if (!cwdNonce.isEmpty()) action.prepend(QStringLiteral("printf '\\033]777;NitoCode:%1:%s\\007' \"$$\" && ").arg(cwdNonce));
        command << ("exec /bin/sh -c " + shellQuoteArg("cd -- " + target + " && " + action));
    }
    return result;
}

SshCommand buildTerminalMasterCommand(const Profile &p, const QString &controlPath) {
    if (p.sftpOnly) return {};
    auto result = buildSshCommand(p);
    auto &command = result.arguments;
    if (command.isEmpty()) return {};
    const auto destination = command.takeLast();
    command << "-N" << "-T" << "-o" << "RemoteCommand=none" << "-o" << "ControlMaster=ask"
            << "-S" << QString(controlPath).replace('%', "%%") << "-o" << "ControlPersist=no"
            << "-o" << "ForkAfterAuthentication=no" << "-o" << "PermitLocalCommand=no"
            << "-o" << "ConnectTimeout=15" << destination;
    return result;
}

QStringList buildSshControlCheckCommand(const Profile &p, const QString &controlPath) {
    if (p.sftpOnly || !validProfileConnectionMode(p.connectionMode)) return {};
    return {"ssh", "-F", QProcess::nullDevice(), "-o", "IdentityAgent=none", "-o", "IdentityFile=none",
        "-o", "CertificateFile=none", "-o", "UserKnownHostsFile=" + QProcess::nullDevice(),
        "-o", "GlobalKnownHostsFile=" + QProcess::nullDevice(), "-o", "StrictHostKeyChecking=yes",
        "-o", "NitoConnectionMode=" + p.connectionMode,
        "-S", QString(controlPath).replace('%', "%%"), "-O", "check",
        "-p", p.port, p.user + "@" + normalizeHostForSSH(p.host)};
}

QString shellQuoteArg(const QString &a) {
    QString q = a;
    q.replace("'", "'\\''");
    return "'" + q + "'";
}

SshCommand buildPortForwardCommand(const Profile &p, const PortForward &forward, const QString &controlPath) {
    return buildDatabaseForward(p,forward,controlPath,QStringLiteral("127.0.0.1"));
}
SshCommand buildDatabaseForward(const Profile &p, const PortForward &forward, const QString &controlPath, const QString &remoteHost) {
    if (p.sftpOnly || !Pg::hostValid(remoteHost) || forward.localPort < 1 || forward.localPort > 65535 || forward.remotePort < 1 || forward.remotePort > 65535) return {};
    const auto host = remoteHost.contains(':') ? "[" + remoteHost + "]" : remoteHost;
    auto result = buildSshCommand(p);
    auto &command = result.arguments;
    if (command.isEmpty()) return {};
    const QString destination = command.takeLast();

#ifdef Q_OS_WIN
    Q_UNUSED(controlPath);command << "-v";
#endif
    command << "-N" << "-T" << "-o" << "ExitOnForwardFailure=yes"
            << "-o" << "ForkAfterAuthentication=no"
#ifndef Q_OS_WIN
            << "-o" << (controlPath.isEmpty() ? "ControlMaster=no" : "ControlMaster=ask")
            << "-S" << (controlPath.isEmpty() ? "none" : QString(controlPath).replace('%', "%%"))
#endif
#ifndef Q_OS_WIN
            << "-o" << "ControlPersist=no"
#endif
            << "-o" << "PermitLocalCommand=no"
            << "-o" << "ConnectTimeout=15"
            << "-L" << QString("127.0.0.1:%1:%2:%3")
                            .arg(forward.localPort).arg(host).arg(forward.remotePort)
            << destination;
    return result;
}
