#include "managed_files.h"
#include "exit_saves.h"
#include "profile_vault.h"
#include "background_thread.h"
#include <QRegularExpression>
#include <QCoreApplication>
#include <QFileSystemWatcher>
#include <QPointer>
#include <QThread>
#include <QTimer>
#include "trusted_servers.h"
#include "unicode_scalar.h"
#include "profile.h"
#include "browser_preferences.h"
#include "i18n.h"
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QMap>
#include <QMutex>
#include <QMutexLocker>
#include <QSet>
#include <QUuid>
#include <QtEndian>
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <memory>
#include <limits>
#ifdef Q_OS_WIN
#include "windows/win_platform.h"
#else
#include "native_file.h"
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#ifdef Q_OS_WIN
#include "profile_database.h"
#endif

namespace {
constexpr qsizetype MaximumFile = 1024 * 1024;
constexpr qsizetype MaximumBackup = 8 * 1024 * 1024;
constexpr qsizetype MaximumServers = 1024;
QMutex storageMutex;
bool fail(QString *error, const QString &message) { if (error) *error = message; return false; }
QString accessError() { return I18n::text("Could not access trusted servers."); }
QString invalidError() { return I18n::text("Invalid trusted server data."); }
QString conflictError() { return I18n::text("Trusted server keys conflict; nothing was overwritten."); }
#ifndef Q_OS_WIN
QString systemError() { return accessError() + '\n' + QString::fromLocal8Bit(std::strerror(errno)); }
#endif
QString activeRoot() { return QFileInfo(BrowserPreferences::sshDirectory()).absolutePath(); }
QString canonicalHost(QString host) {
    if (host.startsWith('[') && host.endsWith(']')) host = host.mid(1, host.size() - 2);
    if (host.isEmpty() || host.size() > 1024 || host.startsWith('-') || host.startsWith('.') || host.contains(QChar::Null)) return {};
    for (const auto ch : host)
        if (!ch.isLetterOrNumber() && ch != '.' && ch != '-' && ch != '_' && ch != ':' && ch != '%') return {};
    const auto scope = host.indexOf('%');
    if (scope >= 0 && (!host.first(scope).contains(':') || scope + 1 == host.size() || host.indexOf('%', scope + 1) >= 0)) return {};
    return scope < 0 ? host.toLower() : host.first(scope).toLower() + host.mid(scope);
}
QString identifier(const QString &host, int port) {
    return QString::fromLatin1(QCryptographicHash::hash((host + '\n' + QString::number(port)).toUtf8(), QCryptographicHash::Sha256).toHex());
}
bool validId(const QString &id) {
    if (id.size() != 64) return false;
    for (const auto ch : id) if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return false;
    return true;
}
bool validDisplayName(const QString &name) {
    if (name.isEmpty() || name.size() > 80 || name.trimmed() != name || QString::fromUtf8(name.toUtf8()) != name || hasBidiControls(name)) return false;
    for (const auto ch : name) if (ch.category() == QChar::Other_Control || ch == QChar::LineSeparator || ch == QChar::ParagraphSeparator) return false;
    return true;
}
struct ServerNames {
    QMap<QString,QString> values;
    int next = 1;
};
QString displayIdentity(const QString &name) {
    return name.normalized(QString::NormalizationForm_C).toCaseFolded().normalized(QString::NormalizationForm_C);
}
QString nextName(ServerNames &names, const QString &wanted = {}) {
    const auto taken = [&names](const QString &name) {
        return std::any_of(names.values.cbegin(),names.values.cend(),[&](const auto &stored) { return displayIdentity(stored) == displayIdentity(name); });
    };
    static const QRegularExpression numbered(QStringLiteral("\\AServer([1-9][0-9]{0,8})\\z"));
    if (const auto own = UnicodeScalar::onlyLettersAndDigits(wanted); !own.isEmpty() && !taken(own)) {
        if (const auto match = numbered.match(own); match.hasMatch())
            if (const int number = match.captured(1).toInt(); number >= names.next) names.next = number+1;
        return own;
    }
    for (qsizetype attempt=0;attempt<=names.values.size();++attempt) {
        const int number=names.next;
        names.next=number==std::numeric_limits<int>::max() ? 1 : number+1;
        const auto name = QStringLiteral("Server") + QString::number(number);
        if (!taken(name)) return name;
    }
    return {};
}
bool assignName(ServerNames &names, const QString &id, QString name, QString *error) {
    if (name.isEmpty()) name = nextName(names);
    if (name.isEmpty()) return fail(error,invalidError());
    if (names.values.value(id) != name)
        for (auto stored = names.values.cbegin(); stored != names.values.cend(); ++stored)
            if (stored.key() != id && displayIdentity(stored.value()) == displayIdentity(name))
                return fail(error,"A different trusted server already uses this name.");
    static const QRegularExpression numbered(QStringLiteral("\\AServer([1-9][0-9]{0,8})\\z"));
    if (const auto match = numbered.match(name); match.hasMatch())
        if (const int number = match.captured(1).toInt(); number >= names.next) names.next = number+1;
    names.values.insert(id,name); return true;
}
bool readNames(const QMap<QString,QByteArray> &files, ServerNames &names, QString *error) {
    names = {};
    const auto found = files.constFind("trusted-server-names");
    if (found != files.cend()) {
        if (found->size() > 1024*1024) return fail(error,invalidError());
        QJsonParseError parser;
        const auto document = QJsonDocument::fromJson(*found,&parser);
        if (parser.error != QJsonParseError::NoError || !document.isObject()) return fail(error,invalidError());
        const auto object = document.object(); const auto next = object.value("next");
        if (object.value("version").toDouble() != 1 || !object.value("names").isObject() || !next.isDouble()
            || next.toInt(-1) < 1 || next.toDouble() != next.toInt(-1)) return fail(error,invalidError());
        names.next = next.toInt();
        const auto values = object.value("names").toObject();
        if (values.size() > MaximumServers) return fail(error,invalidError());
        for (auto it = values.begin(); it != values.end(); ++it) {
            if (!validId(it.key()) || !it.value().isString() || !validDisplayName(it.value().toString())
                || !files.contains("trusted-servers/" + it.key() + ".known_hosts")) return fail(error,invalidError());
            names.values.insert(it.key(),it.value().toString());
        }
    }
    for (auto it = files.cbegin(); it != files.cend(); ++it) if (it.key().startsWith("trusted-servers/")) {
        const auto id = it.key().mid(16).chopped(12);
        if (!it.key().endsWith(".known_hosts") || !validId(id)) return fail(error,invalidError());
        if (names.values.contains(id)) continue;
        const auto name = nextName(names); if (name.isEmpty()) return fail(error,invalidError());
        names.values.insert(id,name);
    }
    return names.values.size() <= MaximumServers || fail(error,invalidError());
}
QByteArray encodeNames(const ServerNames &names) {
    QJsonObject values;
    for (auto it = names.values.cbegin(); it != names.values.cend(); ++it) values.insert(it.key(),it.value());
    return QJsonDocument(QJsonObject{{"version",1},{"next",names.next},{"names",values}}).toJson(QJsonDocument::Compact);
}
bool takeString(const QByteArray &bytes, qsizetype &position, QByteArray &value) {
    if (bytes.size() - position < 4) return false;
    const auto size = qFromBigEndian<quint32>(bytes.constData() + position); position += 4;
    if (size > quint64(bytes.size() - position)) return false;
    value = bytes.mid(position, size); position += size; return true;
}
bool positiveInteger(const QByteArray &value) {
    if (value.isEmpty() || quint8(value[0]) >= 128) return false;
    if (value[0] == '\0' && (value.size() == 1 || quint8(value[1]) < 128)) return false;
    return true;
}
bool publicBlob(const QByteArray &type, const QByteArray &blob) {
    if (blob.size() > 65536) return false;
    qsizetype offset = 0; QByteArray encodedType, first, second, application;
    if (!takeString(blob, offset, encodedType) || encodedType != type || !takeString(blob, offset, first)) return false;
    if (type == "ssh-ed25519") {
        if (first.size() != 32) return false;
    } else if (type == "ssh-mldsa44-ed25519" || type == "ssh-mldsa44-ed25519@openssh.com") {
        if (first.size() != 1344) return false;
    } else if (type == "ssh-rsa") {
        if (!takeString(blob, offset, second) || first.size() > 16 || second.size() < 128 || second.size() > 2049
            || !positiveInteger(first) || !positiveInteger(second)) return false;
    } else if (type == "sk-ssh-ed25519@openssh.com") {
        if (first.size() != 32 || !takeString(blob, offset, application) || application.isEmpty() || application.size() > 1024) return false;
    } else {
        const bool hardware = type == "sk-ecdsa-sha2-nistp256@openssh.com";
        const QByteArray curve = hardware ? QByteArray("nistp256") : type.mid(11);
        int coordinate = 0;
        if (curve == "nistp256") coordinate = 32;
        else if (curve == "nistp384") coordinate = 48;
        else if (curve == "nistp521") coordinate = 66;
        if ((!hardware && type != "ecdsa-sha2-" + curve) || !coordinate || first != curve || !takeString(blob, offset, second) || second.isEmpty()) return false;
        if (!((second[0] == '\x04' && second.size() == 1 + 2 * coordinate)
            || ((second[0] == '\x02' || second[0] == '\x03') && second.size() == 1 + coordinate))) return false;
        if (hardware && (!takeString(blob, offset, application) || application.isEmpty() || application.size() > 1024)) return false;
    }
    return offset == blob.size();
}
struct Server {
    QString id, host, name;
    int port = 22;
    QByteArray bytes;
    QVector<TrustedServers::Entry> entries;
    QSet<QByteArray> keys;
};
QByteArray backupBytes(const QVector<Server> &servers) {
    QJsonArray items;
    for (const auto &server : servers) {
        QJsonObject item{{"host",server.host},{"port",server.port},{"knownHosts",QString::fromLatin1(server.bytes.toBase64())}};
        if (!server.name.isEmpty()) item.insert("name",server.name);
        items.append(item);
    }
    return QJsonDocument(QJsonObject{{"version", 1}, {"servers", items}}).toJson(QJsonDocument::Compact);
}
bool parseToken(const QByteArray &token, QString &host, int &port) {
    const auto text = QString::fromUtf8(token);
    if (text.toUtf8() != token) return false;
    port = 22; host = text;
    if (text.startsWith('[')) {
        const auto bracket = text.indexOf("]:");
        if (bracket < 2) return false;
        bool ok = false; const auto number = text.mid(bracket + 2); port = number.toInt(&ok);
        if (!ok || QString::number(port) != number || port == 22) return false;
        host = text.mid(1, bracket - 1);
    }
    const auto scope = host.indexOf('%');
    if (scope >= 0) {
        const auto encoded = host.mid(scope + 1);
        if (!encoded.startsWith("nito-")) return false;
        const auto hex = encoded.mid(5).toLatin1();
        const auto decoded = QByteArray::fromHex(hex);
        if (hex.isEmpty() || decoded.toHex() != hex) return false;
        const auto original = QString::fromUtf8(decoded);
        if (original.toUtf8() != decoded) return false;
        host = host.first(scope + 1) + original;
    }
    const auto canonical = canonicalHost(host);
    if (canonical.isEmpty() || canonical != host || port < 1 || port > 65535) return false;
    return TrustedServers::hostToken(host, port).toUtf8() == token;
}
bool parseServer(const QByteArray &bytes, Server &server, const QString &expectedId = {}) {
    if (bytes.size() > MaximumFile || bytes.contains('\0')) return false;
    Server parsed; QMap<QByteArray, QByteArray> algorithms;
    for (auto line : bytes.split('\n')) {
        if (line.endsWith('\r')) line.chop(1);
        if (line.trimmed().isEmpty()) continue;
        if (line.size() > 98304) return false;
        for (const auto ch : line) if ((quint8(ch) < 32 && ch != '\t') || quint8(ch) == 127) return false;
        const auto fields = line.simplified().split(' ');
        QString host; int port = 22;
        if (fields.size() < 3 || !parseToken(fields[0], host, port)) return false;
        const auto decoded = QByteArray::fromBase64Encoding(fields[2], QByteArray::AbortOnBase64DecodingErrors);
        if (!decoded || decoded.decoded.toBase64() != fields[2] || !publicBlob(fields[1], decoded.decoded)) return false;
        const auto id = identifier(host, port);
        if ((!expectedId.isEmpty() && id != expectedId) || (!parsed.id.isEmpty() && parsed.id != id)) return false;
        const auto key = fields[1] + ' ' + fields[2];
        if (algorithms.contains(fields[1]) && algorithms[fields[1]] != key) return false;
        algorithms[fields[1]] = key;
        parsed.id = id; parsed.host = host; parsed.port = port;
        if (parsed.keys.contains(key)) continue;
        parsed.keys.insert(key);
        parsed.bytes += fields[0] + ' ' + key + '\n';
        parsed.entries.append({id, host, port, QString::fromLatin1(fields[1]),
            "SHA256:" + QString::fromLatin1(QCryptographicHash::hash(decoded.decoded, QCryptographicHash::Sha256).toBase64(QByteArray::OmitTrailingEquals))});
    }
    server = std::move(parsed); return true;
}
bool parseBackup(const QByteArray &bytes, QVector<Server> &servers, QString *error) {
    servers.clear();
    if (bytes.isEmpty() || bytes.size() > MaximumBackup) return fail(error, invalidError());
    QJsonParseError parser; const auto document = QJsonDocument::fromJson(bytes, &parser);
    if (parser.error != QJsonParseError::NoError || !document.isObject()) return fail(error, invalidError());
    const auto object = document.object();
    if (object.value("version").toDouble() != 1 || !object.value("servers").isArray()) return fail(error, invalidError());
    const auto list = object.value("servers").toArray();
    if (list.size() > MaximumServers) return fail(error, invalidError());
    QSet<QString> ids;
    for (const auto value : list) {
        if (!value.isObject()) return fail(error, invalidError());
        const auto item = value.toObject(); const auto portValue = item.value("port");
        if (!item.value("host").isString() || !item.value("knownHosts").isString() || !portValue.isDouble()) return fail(error, invalidError());
        const auto host = item.value("host").toString(); const int port = portValue.toInt(-1);
        if (canonicalHost(host) != host || host.isEmpty() || portValue.toDouble() != port || port < 1 || port > 65535) return fail(error, invalidError());
        const auto encoded = item.value("knownHosts").toString().toLatin1();
        if (QString::fromLatin1(encoded) != item.value("knownHosts").toString()) return fail(error, invalidError());
        const auto decoded = QByteArray::fromBase64Encoding(encoded, QByteArray::AbortOnBase64DecodingErrors);
        Server server;
        if (!decoded || decoded.decoded.toBase64() != encoded || !parseServer(decoded.decoded, server, identifier(host, port))
            || server.keys.isEmpty() || server.host != host || server.port != port || ids.contains(server.id)) return fail(error, invalidError());
        if (item.contains("name")) {
            if (!item.value("name").isString() || !validDisplayName(item.value("name").toString())) return fail(error,invalidError());
            server.name = item.value("name").toString();
        }
        ids.insert(server.id); servers.append(std::move(server));
    }
    std::sort(servers.begin(), servers.end(), [](const auto &first, const auto &second) { return first.id < second.id; });
    return true;
}
class Folder {
public:
    QString path;
#ifdef Q_OS_WIN
    WinPlatform::Handle handle;
    std::unique_ptr<WinPlatform::Parents> parents;
#else
    int fd = -1;
    ~Folder() { if (fd >= 0) ::close(fd); }
#endif
    bool available = false;
    bool managed = false;
    ManagedFiles::Data protectedFiles;
    bool open(const QString &root, bool create, QString *error) {
        Q_UNUSED(create);
        managed = true;
        available = ManagedFiles::load(root,protectedFiles,error);
        return available;
    }

    bool read(const QString &name, QByteArray &bytes, bool &exists, QString *error) const {
        if (managed) { const auto key = "trusted-servers/" + name; exists = protectedFiles.files.contains(key); bytes = protectedFiles.files.value(key); return true; }
        bytes.clear(); exists = false;
        if (!available) return true;
#ifdef Q_OS_WIN
        try {
            const auto file = QDir(path).filePath(name);
            const auto native = WinPlatform::nativePath(file);
            if (GetFileAttributesW(reinterpret_cast<LPCWSTR>(native.utf16())) == INVALID_FILE_ATTRIBUTES) {
                if (GetLastError() == ERROR_FILE_NOT_FOUND) return true;
                return fail(error, accessError());
            }
            auto source = WinPlatform::open(file, GENERIC_READ);
            const auto info = WinPlatform::info(source.value);
            if ((info.st_mode & 0170000) != 0100000 || info.st_size > MaximumFile) return fail(error, invalidError());
            bytes.resize(qsizetype(info.st_size)); DWORD read = 0;
            if ((!bytes.isEmpty() && (!ReadFile(source.value, bytes.data(), DWORD(bytes.size()), &read, nullptr) || read != DWORD(bytes.size())))
                || WinPlatform::info(source.value).st_size != info.st_size) return fail(error, accessError());
            exists = true; return true;
        } catch (const std::exception &failure) { return fail(error, accessError() + '\n' + QString::fromUtf8(failure.what())); }
#else
        const int source = ::openat(fd, QFile::encodeName(name).constData(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (source < 0) { if (errno == ENOENT) return true; return fail(error, systemError()); }
        struct stat before{}, after{};
        if (::fstat(source, &before) != 0 || !S_ISREG(before.st_mode) || before.st_size > MaximumFile || before.st_uid != ::geteuid() || before.st_nlink != 1) {
            ::close(source); return fail(error, invalidError());
        }
        QFile stream;
        if (!stream.open(source, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) { ::close(source); return fail(error, accessError()); }
        bytes = stream.read(MaximumFile + 1);
        if (stream.error() != QFileDevice::NoError || bytes.size() > MaximumFile || ::fstat(source, &after) != 0
            || before.st_size != after.st_size || bytes.size() != after.st_size) return fail(error, accessError());
        exists = true; return true;
#endif
    }
    bool names(QStringList &result, QString *error) const {
        if (managed) {
            result.clear();
            for (auto it = protectedFiles.files.cbegin(); it != protectedFiles.files.cend(); ++it) if (it.key().startsWith("trusted-servers/")) {
                const auto name = it.key().mid(16);
                if (!name.endsWith(".known_hosts") || !validId(name.chopped(12))) return fail(error, invalidError());
                result.append(name);
            }
            return result.size() <= MaximumServers || fail(error, invalidError());
        }
        result.clear(); if (!available) return true;
#ifdef Q_OS_WIN
        result = QDir(path).entryList({"*.known_hosts"}, QDir::Files | QDir::System | QDir::Hidden, QDir::Name);
#else
        const int scan = ::openat(fd, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (scan < 0) return fail(error, systemError());
        DIR *directory = ::fdopendir(scan);
        if (!directory) { ::close(scan); return fail(error, systemError()); }
        int code = 0;
        for (;;) {
            errno = 0; const auto *item = ::readdir(directory);
            if (!item) { code = errno; break; }
            const auto name = QFile::decodeName(item->d_name);
            if (name.endsWith(".known_hosts")) result.append(name);
            if (result.size() > MaximumServers) break;
        }
        ::closedir(directory);
        if (code) { errno = code; return fail(error, systemError()); }
#endif
        if (result.size() > MaximumServers) return fail(error, invalidError());
        result.sort();
        for (const auto &name : result) if (!validId(name.chopped(12))) return fail(error, invalidError());
        return true;
    }
    bool create(const QString &name, const QByteArray &bytes, QString *error) const {
#ifdef Q_OS_WIN
        try {
            auto target = WinPlatform::open(QDir(path).filePath(name), GENERIC_READ | GENERIC_WRITE | DELETE, CREATE_NEW, true);
            DWORD written = 0;
            if ((!bytes.isEmpty() && (!WriteFile(target.value, bytes.constData(), DWORD(bytes.size()), &written, nullptr) || written != DWORD(bytes.size())))
                || !FlushFileBuffers(target.value)) {
                FILE_DISPOSITION_INFO remove{TRUE}; SetFileInformationByHandle(target.value, FileDispositionInfo, &remove, sizeof remove);
                return fail(error, accessError());
            }
            return true;
        } catch (const std::exception &failure) { return fail(error, accessError() + '\n' + QString::fromUtf8(failure.what())); }
#else
        const auto encoded = QFile::encodeName(name);
        const int target = ::openat(fd, encoded.constData(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (target < 0) return fail(error, systemError());
        qsizetype offset = 0;
        while (offset < bytes.size()) {
            const auto written = ::write(target, bytes.constData() + offset, size_t(bytes.size() - offset));
            if (written < 0 && errno == EINTR) continue;
            if (written <= 0) { const int code = errno; ::close(target); ::unlinkat(fd, encoded.constData(), 0); errno = code; return fail(error, systemError()); }
            offset += written;
        }
        const bool ok = NativeFile::syncFile(target) == 0;
        const int code = errno; ::close(target);
        if (!ok) { ::unlinkat(fd, encoded.constData(), 0); errno = code; return fail(error, systemError()); }
        return true;
#endif
    }
    bool remove(const QString &name, QString *error) const {
#ifdef Q_OS_WIN
        try {
            auto target = WinPlatform::open(QDir(path).filePath(name), DELETE);
            const auto details = WinPlatform::info(target.value);
            if ((details.st_mode & 0170000) != 0100000) return fail(error, invalidError());
            FILE_DISPOSITION_INFO remove{TRUE};
            return SetFileInformationByHandle(target.value, FileDispositionInfo, &remove, sizeof remove) || fail(error, accessError());
        } catch (const std::exception &failure) { return fail(error, accessError() + '\n' + QString::fromUtf8(failure.what())); }
#else
        struct stat info{};
        const auto encoded = QFile::encodeName(name);
        if (::fstatat(fd, encoded.constData(), &info, AT_SYMLINK_NOFOLLOW) != 0) return errno == ENOENT || fail(error, systemError());
        if (!S_ISREG(info.st_mode) || info.st_uid != ::geteuid() || info.st_nlink != 1) return fail(error, invalidError());
        return ::unlinkat(fd, encoded.constData(), 0) == 0 || fail(error, systemError());
#endif
    }
    bool publish(const QString &temporary, const QString &target, QString *error) const {
#ifdef Q_OS_WIN
        try {
            auto staged = WinPlatform::open(QDir(path).filePath(temporary), DELETE);
            WinPlatform::rename(staged.value, QDir(path).filePath(target), false); return true;
        } catch (const std::exception &failure) { return fail(error, accessError() + '\n' + QString::fromUtf8(failure.what())); }
#else
        const auto from = QFile::encodeName(temporary), to = QFile::encodeName(target);
        if (::linkat(fd, from.constData(), fd, to.constData(), 0) != 0) return fail(error, systemError());
        if (::unlinkat(fd, from.constData(), 0) != 0) { const int code = errno; ::unlinkat(fd, to.constData(), 0); errno = code; return fail(error, systemError()); }
        return true;
#endif
    }
    bool sync(QString *error) const {
#ifdef Q_OS_WIN
        Q_UNUSED(error); return true;
#else
        return !available || NativeFile::syncFile(fd) == 0 || fail(error, systemError());
#endif
    }
};
bool readServers(Folder &folder, QVector<Server> &servers, QString *error) {
    servers.clear(); QStringList names;
    if (!folder.names(names, error)) return false;
    ServerNames labels;
    if (folder.managed && !readNames(folder.protectedFiles.files,labels,error)) return false;
    qsizetype total = 0;
    for (const auto &name : names) {
        QByteArray bytes; bool exists = false; Server server;
        if (!folder.read(name, bytes, exists, error)) return false;
        if (!exists) continue;
        total += bytes.size();
        if (total > MaximumBackup || !parseServer(bytes, server, name.chopped(12))) return fail(error, invalidError());
        if (!server.keys.isEmpty()) { server.name = labels.values.value(server.id); servers.append(std::move(server)); }
    }
    return true;
}
bool importPlan(Folder &folder, const QVector<Server> &incoming, QVector<Server> &needed, QString *error) {
    needed.clear();
    QStringList names;
    if (!folder.names(names, error)) return false;
    for (const auto &server : incoming) {
        if (!server.name.isEmpty() && !UnicodeScalar::lettersAndDigits(server.name))
            return fail(error,I18n::text("Trusted server names may contain letters and digits only."));
        QByteArray existing; bool exists = false;
        if (!folder.read(server.id + ".known_hosts", existing, exists, error)) return false;
        if (!exists) { needed.append(server); continue; }
        Server old;
        if (!parseServer(existing, old, server.id)) return fail(error, invalidError());
        if (old.keys.isEmpty()) return fail(error, conflictError());
        for (const auto &key : server.keys) if (!old.keys.contains(key)) return fail(error, conflictError());
    }
    if (names.size() + needed.size() > MaximumServers) return fail(error, invalidError());
    QVector<Server> combined;
    if (!readServers(folder, combined, error)) return false;
    if (folder.managed) {
        ServerNames names; if (!readNames(folder.protectedFiles.files,names,error)) return false;
        for (auto &server : needed) {
            if (!assignName(names,server.id,server.name,error)) return false;
            server.name = names.values.value(server.id);
        }
    }
    const auto identity = [](const QString &name) { return name.normalized(QString::NormalizationForm_C).toCaseFolded().normalized(QString::NormalizationForm_C); };
    QSet<QString> importedNames;
    for (const auto &server : needed) {
        if (server.name.isEmpty()) continue;
        const auto name = identity(server.name);
        if (importedNames.contains(name) || std::any_of(combined.cbegin(),combined.cend(),[&](const auto &stored) {
            return !stored.name.isEmpty() && identity(stored.name) == name;
        })) return fail(error,conflictError());
        importedNames.insert(name);
    }
    combined += needed;
    if (backupBytes(combined).size() > MaximumBackup) return fail(error, invalidError());
    return true;
}

struct RuntimeTrust {
    QString root, id, path;
    QByteArray saved;
    std::weak_ptr<const QString> users;
    QString wanted{};
};
QVector<RuntimeTrust> runtimeTrust;
QPointer<QFileSystemWatcher> trustWatcher;
struct RuntimeIdentity { QString root,id,path; };
QMap<QString,RuntimeIdentity> watchedRuntime;
QMap<QString,RuntimeIdentity> pendingRuntime;
QPointer<QTimer> runtimeTimer;
bool runtimeWorker=false, runtimeQuitting=false;
void queueRuntime(const RuntimeIdentity &identity);
void watchRuntime();
#ifdef Q_OS_WIN
bool persistRuntimeChecked(RuntimeTrust &item, QString *error);
#endif
bool persistRuntime(RuntimeTrust &item, QString *error) {
#ifdef Q_OS_WIN
    QString reason; const bool ok = persistRuntimeChecked(item, &reason);
    if (!ok) ProfileDatabase::traceStep("trust persist failed", reason);
    if (error) *error = reason;
    return ok;
}
bool persistRuntimeChecked(RuntimeTrust &item, QString *error) {
#endif
    if (ExitSaves::discarded()) return true;
    QByteArray bytes;
#ifdef Q_OS_WIN
    if (!ManagedFiles::readTemporary(item.path, bytes, MaximumFile, error)) { ProfileDatabase::traceStep("trust persist: file not read"); return false; }
    if (bytes.isEmpty() || bytes == item.saved) { ProfileDatabase::traceStep("trust persist: nothing new", QString::number(bytes.size())); return true; }
    ProfileDatabase::traceStep("trust persist: new", QString::number(bytes.size()));
#else
    if (!ManagedFiles::readTemporary(item.path, bytes, MaximumFile, error)) return false;
    if (bytes.isEmpty() || bytes == item.saved) return true;
#endif
    Server server;
    if (!parseServer(bytes, server, item.id) || server.keys.isEmpty()) return fail(error, invalidError());
    ManagedFiles::Data data;
    if (!ManagedFiles::load(item.root, data, error)) return false;
    const auto key = "trusted-servers/" + item.id + ".known_hosts";
    const auto previous = data.files.value(key);
    if (previous != server.bytes) {
        if (!previous.isEmpty()) {
            Server old;
            if (!parseServer(previous, old, item.id)) return fail(error, invalidError());
            for (const auto &value : old.keys) if (!server.keys.contains(value)) return fail(error, conflictError());
        }
        auto files = data.files; files.insert(key, server.bytes);
        ServerNames names;
        if (!readNames(data.files,names,error)) return false;
        if (!names.values.contains(item.id)) {
            const auto name = nextName(names,item.wanted); if (name.isEmpty()) return fail(error,invalidError());
            names.values.insert(item.id,name);
        }
        files.insert("trusted-server-names",encodeNames(names));
        qsizetype count = 0, size = 0;
        for (auto it = files.cbegin(); it != files.cend(); ++it) if (it.key().startsWith("trusted-servers/")) { ++count; size += it.value().size(); }
        if (count > MaximumServers || size > MaximumBackup) return fail(error, invalidError());
        if (!ManagedFiles::save(item.root, data, files, error)) return false;
    }
    item.saved = std::move(bytes);
    return true;
}
bool removeRuntimeFile(const QString &path) {
    const QFileInfo info(path);
    return QFile::remove(path) || (!info.exists() && !info.isSymLink());
}
bool flushRuntime(QString *error, const QString &root = {}, const QString &id = {}) {
    bool ok = true, removed = false;
    for (auto it = runtimeTrust.begin(); it != runtimeTrust.end();) {
        if ((!root.isEmpty() && it->root != root) || (!id.isEmpty() && it->id != id)) { ++it; continue; }
        if (!persistRuntime(*it, ok ? error : nullptr)) { ok = false; ++it; continue; }
        if (it->users.expired() && removeRuntimeFile(it->path)) {
            it = runtimeTrust.erase(it);
            removed = true;
        } else ++it;
    }
    if (removed) watchRuntime();
    return ok;
}
void queueRuntime(const RuntimeIdentity &identity) {
    auto *app=QCoreApplication::instance(); if (!app) return;
    if (QThread::currentThread()!=app->thread()) {
        QMetaObject::invokeMethod(app,[identity] { queueRuntime(identity); },Qt::QueuedConnection); return;
    }
    if (runtimeQuitting || app->property("nitoRestoreInProgress").toBool()) return;
    pendingRuntime.insert(identity.path,identity);
    if (!runtimeTimer) {
        runtimeTimer=new QTimer(app); runtimeTimer->setSingleShot(true); runtimeTimer->setInterval(100);
        QObject::connect(app,&QCoreApplication::aboutToQuit,app,[] { runtimeQuitting=true; pendingRuntime.clear(); if (runtimeTimer) runtimeTimer->stop(); });
        QObject::connect(runtimeTimer,&QTimer::timeout,app,[] {
            auto *app=QCoreApplication::instance();
            if (!app || runtimeWorker || runtimeQuitting || app->property("nitoRestoreInProgress").toBool()) return;
            const auto identities=pendingRuntime; pendingRuntime.clear(); if (identities.isEmpty()) return;
            const auto token=ProfileVault::cancellationToken(); auto stopped=std::make_shared<std::atomic_bool>(false);
            runtimeWorker=true;
            auto *worker=QThread::create([identities,token,stopped] {
                const bool ok=ProfileVault::withOperation(token,[&] {
                    const QMutexLocker lock(&storageMutex);
                    bool allSaved=true;
                    for (const auto &identity : identities) {
                        if (stopped->load() || ProfileVault::operationCanceled()) return false;
                        const auto item=std::find_if(runtimeTrust.begin(),runtimeTrust.end(),[&](const auto &entry) {
                            return entry.root==identity.root && entry.id==identity.id && entry.path==identity.path;
                        });
                        if (item==runtimeTrust.end()) continue;
                        if (!persistRuntime(*item,nullptr)) { allSaved=false; continue; }
                        if (item->users.expired() && removeRuntimeFile(item->path)) runtimeTrust.erase(item);
                    }
                    watchRuntime(); return allSaved;
                });
                if (ok) ProfileVault::finishOperation(token); else ProfileVault::cancelOperation(token);
            });
            BackgroundThread::start(worker,app,[token,stopped] { stopped->store(true); ProfileVault::cancelOperation(token); },[](bool) {
                runtimeWorker=false;
                auto *app=QCoreApplication::instance();
                if (app && !runtimeQuitting && !app->property("nitoRestoreInProgress").toBool() && !pendingRuntime.isEmpty() && runtimeTimer) runtimeTimer->start();
            });
        });
    }
    if (!runtimeWorker) runtimeTimer->start();
}
void watchRuntime() {
    auto *app=QCoreApplication::instance(); if (!app) return;
    QMap<QString,RuntimeIdentity> identities;
    for (const auto &item : runtimeTrust) identities.insert(item.path,{item.root,item.id,item.path});
    const auto update=[identities] {
        auto *app=QCoreApplication::instance();
        if (!app || runtimeQuitting || app->property("nitoRestoreInProgress").toBool()) return;
        watchedRuntime=identities;
        if (!trustWatcher) {
            if (identities.isEmpty()) return;
            trustWatcher=new QFileSystemWatcher(app);
            QObject::connect(trustWatcher,&QFileSystemWatcher::fileChanged,trustWatcher,[](const QString &path) {
                auto *app=QCoreApplication::instance();
                if (!app || runtimeQuitting || app->property("nitoRestoreInProgress").toBool()) return;
                const auto found=watchedRuntime.constFind(path); if (found!=watchedRuntime.cend()) queueRuntime(*found);
            },Qt::QueuedConnection);
        }
        QSet<QString> wanted; for (auto it=identities.cbegin();it!=identities.cend();++it) wanted.insert(it.key());
        QStringList removed;
        for (const auto &path : trustWatcher->files()) if (!wanted.remove(path)) removed.append(path);
        if (!removed.isEmpty()) trustWatcher->removePaths(removed);
        if (!wanted.isEmpty()) trustWatcher->addPaths(wanted.values());
    };
    if (QThread::currentThread()==app->thread()) update(); else QMetaObject::invokeMethod(app,update,Qt::QueuedConnection);
}
struct RuntimeFileUse {
    explicit RuntimeFileUse(RuntimeIdentity value) : identity(std::move(value)),path(identity.path) {}
    ~RuntimeFileUse() { queueRuntime(identity); }
    const RuntimeIdentity identity;
    const QString path;
};
TrustedServers::File leaseFile(RuntimeTrust &item) {
    if (auto held = item.users.lock()) return held;
    const auto owner = std::make_shared<RuntimeFileUse>(RuntimeIdentity{item.root,item.id,item.path});
    const TrustedServers::File file(owner, &owner->path);
    item.users = file;
    return file;
}
TrustedServers::File runtimeFile(const QString &root, const QString &id, const QByteArray &bytes, const QString &wanted, QString *error) {
    Server server;
    if (!parseServer(bytes, server, id)) { fail(error, invalidError()); return {}; }
    for (auto &item : runtimeTrust) if (item.root == root && item.id == id) {
        QByteArray actual;
        if (!ManagedFiles::readTemporary(item.path, actual, MaximumFile, error)) return {};
        if (actual == bytes) { if (!wanted.isEmpty()) item.wanted = wanted; return leaseFile(item); }
    }
    const auto path = ManagedFiles::temporary(bytes, error);
    if (path.isEmpty()) return {};
    runtimeTrust.append({root, id, path, bytes, {}, wanted});
    watchRuntime();
    return leaseFile(runtimeTrust.last());
}

}

QString TrustedServers::directory() { return directory(activeRoot()); }
QString TrustedServers::directory(const QString &dataDirectory) {
    const auto root = BrowserPreferences::normalizedSshDirectory(dataDirectory);
    return root.isEmpty() ? QString() : QDir(root).filePath("trusted-servers");
}
QString TrustedServers::hostToken(const QString &host, int port) {
    auto canonical = canonicalHost(host);
    if (canonical.isEmpty() || port < 1 || port > 65535) return {};
    const auto scope = canonical.indexOf('%');
    if (scope >= 0) canonical = canonical.first(scope + 1) + "nito-" + QString::fromLatin1(canonical.mid(scope + 1).toUtf8().toHex());
    return port == 22 ? canonical : '[' + canonical + "]:" + QString::number(port);
}
QString TrustedServers::serverId(const QString &host, int port) {
    const auto canonical = canonicalHost(host);
    return canonical.isEmpty() || port < 1 || port > 65535 ? QString() : identifier(canonical, port);
}

bool TrustedServers::isStoragePath(const QString &path) { return isStoragePath(path, activeRoot()); }
bool TrustedServers::isStoragePath(const QString &path, const QString &rootDirectory) {
    const auto storage = QDir::cleanPath(directory(rootDirectory));
    const auto candidate = QDir::cleanPath(QFileInfo(path).absoluteFilePath());
#if defined(Q_OS_WIN) || defined(Q_OS_DARWIN)
    const auto sensitivity = Qt::CaseInsensitive;
#else
    const auto sensitivity = Qt::CaseSensitive;
#endif
    if (candidate.compare(storage, sensitivity) == 0 || candidate.startsWith(storage + '/', sensitivity)) return true;
    auto canonical = QFileInfo(path).canonicalFilePath();
    if (canonical.isEmpty()) {
        QString parent = candidate; QStringList suffix;
        for (int depth = 0; depth < 256 && canonical.isEmpty(); ++depth) {
            const QFileInfo info(parent); const auto next = info.absolutePath();
            if (next == parent) break;
            suffix.prepend(info.fileName()); parent = next;
            canonical = QFileInfo(parent).canonicalFilePath();
        }
        if (!canonical.isEmpty()) canonical = QDir(canonical).filePath(suffix.join('/'));
    }
    const auto root = QFileInfo(storage).canonicalFilePath();
    return !canonical.isEmpty() && !root.isEmpty() && (canonical.compare(root, sensitivity) == 0 || canonical.startsWith(root + '/', sensitivity));
}
TrustedServers::File TrustedServers::prepareFile(const QString &host, int port, QString *error, const QString &profileName) {
    if (error) error->clear();
    const QMutexLocker locker(&storageMutex);
    const auto root = activeRoot();
    const auto canonical = canonicalHost(host);
    if (hostToken(canonical, port).isEmpty()) { fail(error, invalidError()); return {}; }
    const auto id = identifier(canonical, port);
    if (!flushRuntime(error, root, id)) return {};
    Folder folder;
    if (!folder.open(root, true, error)) return {};
    const auto name = id + ".known_hosts";
    QByteArray bytes; bool exists = false; Server server;
    if (!folder.read(name, bytes, exists, error)) return {};
    if (folder.managed) return runtimeFile(root, id, bytes, profileName, error);
    const auto file = QDir(directory(root)).filePath(name);
    if (exists) {
        if (parseServer(bytes, server, id)) return std::make_shared<const QString>(file);
        fail(error, invalidError()); return {};
    }
    QStringList names;
    if (!folder.names(names, error)) return {};
    if (names.size() >= MaximumServers) { fail(error, invalidError()); return {}; }
    return std::make_shared<const QString>(file);
}
bool TrustedServers::prepare(const QString &host, int port, QString *error) { return bool(prepareFile(host, port, error)); }
QVector<TrustedServers::Entry> TrustedServers::entries(QString *error) { return entries(activeRoot(),error); }
QVector<TrustedServers::Entry> TrustedServers::entries(const QString &root, QString *error) {
    if (error) error->clear();
    const QMutexLocker locker(&storageMutex);
    if (!flushRuntime(error, root)) return {};
    Folder folder; QVector<Entry> result; QStringList names;
    if (!folder.open(root, false, error) || !folder.names(names, error)) return {};
    ServerNames labels;
    if (folder.managed && !readNames(folder.protectedFiles.files,labels,error)) return {};
    qsizetype total = 0;
    for (const auto &name : names) {
        QByteArray bytes; bool exists = false; Server server; const auto id = name.chopped(12);
        if (!folder.read(name, bytes, exists, nullptr)) {
            result.append({id, id, 22, invalidError(), {}}); fail(error, invalidError()); continue;
        }
        if (!exists) continue;
        total += bytes.size();
        if (total > MaximumBackup || !parseServer(bytes, server, id)) {
            result.append({id, id, 22, invalidError(), {}}); fail(error, invalidError()); continue;
        }
        result += server.entries;
    }
    for (auto &entry : result) entry.name = labels.values.value(entry.id);
    std::sort(result.begin(), result.end(), [](const Entry &first, const Entry &second) {
        return first.host == second.host ? (first.port == second.port ? first.keyType < second.keyType : first.port < second.port) : first.host < second.host;
    });
    return result;
}
bool TrustedServers::revoke(const QString &id, QString *error) { return revoke(activeRoot(),id,error); }
bool TrustedServers::revoke(const QString &root, const QString &id, QString *error) {
    if (error) error->clear();
    const QMutexLocker locker(&storageMutex);
    if (!validId(id)) return fail(error, invalidError());
    if (ManagedFiles::handles(root)) {
        ManagedFiles::Data data;
        if (!ManagedFiles::load(root, data, error)) return false;
        ServerNames names; if (!readNames(data.files,names,error)) return false;
        names.values.remove(id);
        auto files = data.files; files.remove("trusted-servers/" + id + ".known_hosts");
        files.insert("trusted-server-names",encodeNames(names));
        if (!ManagedFiles::save(root, data, files, error)) return false;
        for (auto it = runtimeTrust.begin(); it != runtimeTrust.end();) {
            if (it->root == root && it->id == id) {
                QFile::remove(it->path); it = runtimeTrust.erase(it);
            } else ++it;
        }
        watchRuntime();
        return true;
    }
    Folder folder;
    return folder.open(root, false, error) && (!folder.available || (folder.remove(id + ".known_hosts", error) && folder.sync(error)));
}
bool TrustedServers::rename(const QString &id, const QString &name, QString *error) { return rename(activeRoot(),id,name,error); }
bool TrustedServers::rename(const QString &root, const QString &id, const QString &name, QString *error) {
    if (error) error->clear();
    const QMutexLocker locker(&storageMutex);
    if (!validId(id)) return fail(error,invalidError());
    if (!UnicodeScalar::lettersAndDigits(name)) return fail(error,I18n::text("Trusted server names may contain letters and digits only."));
    ManagedFiles::Data data;
    if (!flushRuntime(error, root)) return false;
    if (!ManagedFiles::load(root,data,error)) return false;
    Server server;
    const auto found = data.files.constFind("trusted-servers/" + id + ".known_hosts");
    if (found == data.files.cend() || !parseServer(*found,server,id) || server.keys.isEmpty()) return fail(error,invalidError());
    ServerNames names; if (!readNames(data.files,names,error)) return false;
    if (names.values.value(id) == name) return true;
    for (auto it=names.values.cbegin();it!=names.values.cend();++it)
        if (it.key()!=id && displayIdentity(it.value())==displayIdentity(name)) return fail(error,I18n::text("A different trusted server already uses this name."));
    names.values.insert(id,name);
    auto files = data.files; files.insert("trusted-server-names",encodeNames(names));
    return ManagedFiles::save(root,data,files,error);
}
QByteArray TrustedServers::exportData(QString *error) { return exportData(activeRoot(), error); }
QByteArray TrustedServers::exportData(const QString &root, QString *error) {
    if (error) error->clear();
    const QMutexLocker locker(&storageMutex);
    const auto normalized = BrowserPreferences::normalizedSshDirectory(root);
    if (!normalized.isEmpty() && !flushRuntime(error, normalized)) return {};
    Folder folder; QVector<Server> servers;
    if (!folder.open(root, false, error) || !readServers(folder, servers, error)) return {};
    ServerNames names;
    for (const auto &server : servers)
        if (UnicodeScalar::lettersAndDigits(server.name)) names.values.insert(server.id,server.name);
    for (auto &server : servers) {
        if (server.name.isEmpty() || names.values.contains(server.id)) continue;
        server.name=nextName(names);
        if (server.name.isEmpty()) { fail(error,invalidError()); return {}; }
        names.values.insert(server.id,server.name);
    }
    const auto bytes = backupBytes(servers);
    if (bytes.size() > MaximumBackup) { fail(error, invalidError()); return {}; }
    return bytes;
}
bool TrustedServers::snapshotNames(const QMap<QString,QByteArray> &files,int &next,bool &present,QString *error) {
    ServerNames names; if (!readNames(files,names,error)) return false;
    next=names.next; present=files.contains("trusted-server-names"); return true;
}
bool TrustedServers::restoreNames(QMap<QString,QByteArray> &files,int next,bool present,QString *error) {
    if (next<1) return fail(error,invalidError());
    if (!present) { files.remove("trusted-server-names"); return true; }
    ServerNames names; if (!readNames(files,names,error)) return false;
    names.next=next; files.insert("trusted-server-names",encodeNames(names)); return true;
}
bool TrustedServers::snapshotData(const QMap<QString, QByteArray> &files, QByteArray &bytes, QString *error) {
    ServerNames names; QVector<Server> servers;
    if (!readNames(files,names,error)) return false;
    for (auto it = files.cbegin(); it != files.cend(); ++it) if (it.key().startsWith("trusted-servers/")) {
        Server server; const auto id = it.key().mid(16).chopped(12);
        if (!parseServer(it.value(),server,id) || server.keys.isEmpty()) return fail(error,invalidError());
        server.name = names.values.value(id); servers.append(std::move(server));
    }
    bytes = backupBytes(servers); return bytes.size() <= MaximumBackup || fail(error,invalidError());
}
bool TrustedServers::restoreSnapshot(const QByteArray &bytes, QMap<QString, QByteArray> &files, QString *error) {
    QVector<Server> servers; ServerNames names;
    if (!parseBackup(bytes,servers,error)) return false;
    auto result = files;
    for (const auto &server : servers) {
        if (!assignName(names,server.id,server.name,error)) return false;
        result.insert("trusted-servers/" + server.id + ".known_hosts",server.bytes);
    }
    result.insert("trusted-server-names",encodeNames(names)); files = std::move(result); return true;
}
bool TrustedServers::splitData(const QByteArray &bytes, QMap<QString, QByteArray> &items, QString *error) {
    QVector<Server> servers; if (!parseBackup(bytes,servers,error)) return false;
    QMap<QString, QByteArray> result;
    for (const auto &server : servers) result.insert(server.id,backupBytes({server}));
    items = std::move(result); return true;
}
bool TrustedServers::joinData(const QMap<QString, QByteArray> &items, QByteArray &bytes, QString *error) {
    QVector<Server> servers; QSet<QString> names;
    for (auto it = items.cbegin(); it != items.cend(); ++it) {
        QVector<Server> parsed;
        if (!parseBackup(it.value(),parsed,error) || parsed.size() != 1 || parsed.first().id != it.key()) return fail(error,invalidError());
        const auto identity = displayIdentity(parsed.first().name);
        if (!identity.isEmpty() && names.contains(identity)) return fail(error,invalidError());
        names.insert(identity); servers.append(std::move(parsed.first()));
    }
    bytes = backupBytes(servers); return bytes.size() <= MaximumBackup || fail(error,invalidError());
}
bool TrustedServers::validateData(const QByteArray &data, QString *error) {
    if (error) error->clear();
    QVector<Server> servers;
    if (!parseBackup(data,servers,error)) return false;
    for (const auto &server : servers)
        if (!server.name.isEmpty() && !UnicodeScalar::lettersAndDigits(server.name))
            return fail(error,I18n::text("Trusted server names may contain letters and digits only."));
    return true;
}
bool TrustedServers::inspectData(const QByteArray &data, QVector<Entry> &entries, QString *error) {
    if (error) error->clear();
    entries.clear(); QVector<Server> servers;
    if (!parseBackup(data,servers,error)) return false;
    for (const auto &server : servers)
        for (auto entry : server.entries) { entry.name = server.name; entries.append(std::move(entry)); }
    return true;
}
bool TrustedServers::selectData(const QByteArray &data, const QVector<Entry> &selection, QByteArray &result, QString *error) {
    if (error) error->clear();
    result.clear();
    QVector<Server> servers, selected;
    if (!parseBackup(data,servers,error)) return false;
    QSet<QString> wanted;
    const auto identity = [](const Entry &entry) { return entry.id + ':' + entry.keyType + ':' + entry.fingerprint; };
    for (const auto &entry : selection) wanted.insert(identity(entry));
    for (const auto &server : servers) {
        QByteArray lines;
        for (const auto &key : server.keys) {
            const auto line = hostToken(server.host,server.port).toUtf8() + ' ' + key + '\n';
            Server single;
            if (!parseServer(line,single,server.id) || single.entries.size() != 1) return fail(error,invalidError());
            if (wanted.remove(identity(single.entries.first()))) lines += line;
        }
        if (!lines.isEmpty()) {
            Server filtered;
            if (!parseServer(lines,filtered,server.id)) return fail(error,invalidError());
            filtered.name = server.name; selected.append(std::move(filtered));
        }
    }
    if (!wanted.isEmpty()) return fail(error,invalidError());
    if (!selected.isEmpty()) result = backupBytes(selected);
    return true;
}
bool TrustedServers::canImportData(const QString &root, const QByteArray &data, QString *error) {
    if (error) error->clear();
    const QMutexLocker locker(&storageMutex);
    QVector<Server> servers, needed; Folder folder;
    const auto normalized = BrowserPreferences::normalizedSshDirectory(root);
    return parseBackup(data, servers, error) && (normalized.isEmpty() || flushRuntime(error, normalized))
        && folder.open(root, false, error) && importPlan(folder, servers, needed, error);
}
static bool appendServers(QMap<QString,QByteArray> &files, const QVector<Server> &needed, QString *error) {
    ServerNames names; if (!readNames(files,names,error)) return false;
    for (const auto &server : needed) {
        if (!assignName(names,server.id,server.name,error)) return false;
        files.insert("trusted-servers/" + server.id + ".known_hosts",server.bytes);
    }
    files.insert("trusted-server-names",encodeNames(names));
    return true;
}
bool TrustedServers::stageImport(const QString &root, ManagedFiles::Data &target, const QByteArray &data, QString *error) {
    const QMutexLocker locker(&storageMutex);
    QVector<Server> servers,needed; Folder folder;
    const auto normalized=BrowserPreferences::normalizedSshDirectory(root);
    if (!parseBackup(data,servers,error) || (!normalized.isEmpty() && !flushRuntime(error,normalized))) return false;
    folder.managed=true; folder.available=true; folder.protectedFiles=target;
    if (!importPlan(folder,servers,needed,error)) return false;
    return needed.isEmpty() || appendServers(target.files,needed,error);
}
bool TrustedServers::importData(const QByteArray &data, QString *error) { return importData(activeRoot(), data, error); }
bool TrustedServers::importData(const QString &root, const QByteArray &data, QString *error) {
    if (error) error->clear();
    const QMutexLocker locker(&storageMutex);
    QVector<Server> servers, needed; Folder folder;
    const auto normalized = BrowserPreferences::normalizedSshDirectory(root);
    if (!parseBackup(data, servers, error) || (!normalized.isEmpty() && !flushRuntime(error, normalized))
        || !folder.open(root, true, error) || !importPlan(folder, servers, needed, error)) return false;
    if (folder.managed) {
        auto files = folder.protectedFiles.files;
        if (!appendServers(files,needed,error)) return false;
        return ManagedFiles::save(root, folder.protectedFiles, files, error);
    }
    struct Pending { QString staged, target; QByteArray bytes; bool published = false; };
    QVector<Pending> pending;
    auto rollback = [&] {
        bool ok = true;
        for (auto &item : pending) {
            const auto name = item.published ? item.target : item.staged;
            QByteArray current; bool exists = false;
            if (!folder.read(name, current, exists, nullptr)) { ok = false; continue; }
            if (exists && (current != item.bytes || !folder.remove(name, nullptr))) ok = false;
        }
        return folder.sync(nullptr) && ok;
    };
    for (const auto &server : needed) {
        const auto staged = ".import-" + QUuid::createUuid().toString(QUuid::WithoutBraces);
        if (!folder.create(staged, server.bytes, error)) { rollback(); return false; }
        pending.append({staged, server.id + ".known_hosts", server.bytes, false});
        QByteArray written; bool exists = false;
        if (!folder.read(staged, written, exists, error) || !exists || written != server.bytes) { rollback(); return fail(error, accessError()); }
    }
    for (auto &item : pending) {
        if (!folder.publish(item.staged, item.target, error)) { rollback(); return false; }
        item.published = true;
    }
    if (!folder.sync(error)) { rollback(); return false; }
    return true;
}

bool TrustedServers::flush(QString *error) {
    if (error) error->clear();
    const QMutexLocker lock(&storageMutex); return flushRuntime(error);
}
bool TrustedServers::flush(const QString &root, QString *error) {
    if (error) error->clear();
    const auto normalized = BrowserPreferences::normalizedSshDirectory(root);
    if (normalized.isEmpty()) return fail(error, accessError());
    const QMutexLocker lock(&storageMutex); return flushRuntime(error, normalized);
}
