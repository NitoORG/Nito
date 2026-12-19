#include "demo_session.h"
#include <QChar>
#include <QScopedValueRollback>
#include <QScopeGuard>
#include "ssh_errors.h"
#include <QByteArray>
#include <QCryptographicHash>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileDevice>
#include <QFileInfo>
#include <QHash>
#include <QMap>
#include <QIODevice>
#include <QProcess>
#include <QProcessEnvironment>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QStringDecoder>
#include <QUuid>
#include <QVector>
#include <QtEndian>
#include "sftp_client.h"
#include "download_recovery.h"
#include "backup_activity.h"
#include "ssh_process.h"
#include "file_operations.h"
#include "file_checksum.h"
#include "i18n.h"
#include "browser_preferences.h"
#include <exception>
#include <memory>
#include <limits>
#include <new>
#include <vector>
#include "terminal_utils.h"
#include "native_file.h"
#include "editor_text.h"
#include <optional>
#ifndef Q_OS_WIN
#include <dirent.h>
#ifdef Q_OS_LINUX
#include <sys/syscall.h>
#endif
#endif
#include "sftp_transfer_window.h"
#include <openssl/evp.h>

namespace {
constexpr qsizetype MaximumPacket = 4 * 1024 * 1024;
constexpr qsizetype MaximumBufferedOutput = 8 * 1024 * 1024;
constexpr qsizetype MaximumDirectoryNames = 32 * 1024 * 1024;
constexpr quint64 SpaceCheckThreshold = 5 * 1000 * 1000;
constexpr int SpaceCheckMilliseconds = 1000;
constexpr quint64 LargestBlock = 256 * 1024 - 1024;
constexpr quint64 BytesUnderWay = 4 * 1024 * 1024;
QByteArray u32(quint32 n) { QByteArray b(4, 0); qToBigEndian(n, b.data()); return b; }
QByteArray u64(quint64 n) { QByteArray b(8, 0); qToBigEndian(n, b.data()); return b; }
QByteArray str(const QByteArray &s) { return u32(s.size()) + s; }
QByteArray uploadPacket(quint32 id, const QByteArray &handle, quint64 offset, const QByteArray &data) {
    QByteArray packet;
    constexpr qsizetype headerSize = 1 + 4 + 4 + 8 + 4;
    packet.reserve(headerSize + handle.size() + data.size());
    packet += char(6);
    packet += u32(id);
    packet += u32(handle.size());
    packet += handle;
    packet += u64(offset);
    packet += u32(data.size());
    packet += data;
    return packet;
}
QByteArray pathBytes(const QString &p) {
    if (p.contains(QChar::Null)) throw FileError("Invalid filename.");
    return str(p.toUtf8());
}
struct Reader {
    QByteArray b; qsizetype at = 0;
    void need(qsizetype n) { if (n < 0 || n > b.size() - at) throw FileError("Invalid SFTP reply."); }
    quint8 byte() { need(1); return quint8(b[at++]); }
    quint32 number() { need(4); auto n = qFromBigEndian<quint32>(b.constData()+at); at += 4; return n; }
    quint64 large() { need(8); auto n = qFromBigEndian<quint64>(b.constData()+at); at += 8; return n; }
    QByteArray string() { auto n = number(); need(n); auto s = b.mid(at,n); at += n; return s; }
    RemoteEntry attributes() {
        RemoteEntry e; auto flags = number();
        if (flags & ~(0x8000000fU)) throw FileError("Unsupported SFTP attributes.");
        if (flags & 1) { e.size = large(); e.hasSize = true; }
        if (flags & 2) { e.uid = number(); e.gid = number(); e.hasOwner = true; }
        if (flags & 4) e.mode = number();
        if (flags & 8) { number(); e.modified = number(); e.hasModified = true; }
        if (flags & 0x80000000U) {
            auto count = number(); if (count > 1024) throw FileError("Too many SFTP attributes.");
            while (count--) { string(); string(); }
        }
        return e;
    }
};
quint32 code(const QByteArray &packet) { Reader r{packet}; if (r.byte() != 101) return ~0U; return r.number(); }
QString temporaryName(const QString &target, const char *kind, const QString &token) {
    const auto suffix = QString::fromLatin1(kind) + token;
    if ((target.section('/',-1) + suffix).toUtf8().size() <= 255) return target + suffix;
    return target.left(target.lastIndexOf('/')) + '/' + suffix;
}
QByteArray replacementAttributes(bool replace, const RemoteEntry &target, quint32 mode) {
    const bool owner = replace && target.hasOwner;
    return u32(owner ? 2 | 4 : 4) + (owner ? u32(target.uid) + u32(target.gid) : QByteArray()) + u32(mode);
}
QString ownerRefused(const QString &remote) {
    return I18n::text("Could not keep the owner and group of the server file. The original file was not replaced.") + '\n' + remote;
}
bool resumableName(const QString &remote) { return QFileInfo(remote).fileName().toUtf8().size() + 47 <= 255; }
quint32 replacementMode(quint32, quint32 remote) {
    return remote & 0777;
}
QString localError(const QString &p) { return "Could not access local file: " + p + "\n" + QString::fromLocal8Bit(strerror(errno)); }
#ifdef Q_OS_WIN
void rejectLinkOrSpecial(const QFileInfo &f) {
    if (f.isSymLink() || (!f.isDir() && !f.isFile())) throw FileError("Symbolic links and special files are not transferred: " + f.filePath());
}
#endif
bool unchanged(int fd, const NativeFile::Stat &before) {
    NativeFile::Stat after{};
    return NativeFile::stat(fd, &after) == 0 && after.st_size == before.st_size
        && NativeFile::sameTimes(after, before);
}
void attachFile(QFile &file,int fd,QIODevice::OpenMode mode) {
    bool attached = false;
    try { attached = file.open(fd,mode,QFileDevice::AutoCloseHandle); }
    catch (...) { if (!file.isOpen()) NativeFile::close(fd); throw; }
    if (!attached) { NativeFile::close(fd); throw FileError(file.errorString()); }
}
#ifdef Q_OS_WIN
quint32 localDirectoryMode(const QString &path,quint32=0777) { auto file=WinPlatform::open(path,FILE_READ_ATTRIBUTES);if((WinPlatform::info(file.value).st_mode&0170000)!=0040000)throw FileError("Not a folder: "+path);return 0700; }
#else
QByteArray localName(const QString &name) {
    if (!SftpClient::safeName(name)) throw FileError("Invalid filename.");
    return QFile::encodeName(name);
}
QByteArray localPath(const QString &path) {
    if (path.contains(QChar::Null)) throw FileError("Invalid filename.");
    return QFile::encodeName(path);
}
int localDirectoryFlags(bool readable) {
#ifdef O_PATH
    return O_DIRECTORY | O_CLOEXEC | (readable ? O_RDONLY : O_PATH);
#else
    Q_UNUSED(readable);
    return O_DIRECTORY | O_CLOEXEC | O_RDONLY;
#endif
}
class LocalDirectory {
public:
    explicit LocalDirectory(const QString &path, bool readable = false)
        : descriptor(::open(localPath(path).constData(), localDirectoryFlags(readable))) {
        if (descriptor < 0) throw FileError(localError(path));
    }
    LocalDirectory(int parent, const QString &name, const QString &path, bool readable = false)
        : descriptor(::openat(parent, localName(name).constData(), localDirectoryFlags(readable) | O_NOFOLLOW)) {
#ifdef O_PATH
        if (readable && descriptor < 0 && errno == EACCES)
            descriptor = ::openat(parent, localName(name).constData(), localDirectoryFlags(false) | O_NOFOLLOW);
#endif
        if (descriptor < 0) throw FileError(localError(path));
    }
    LocalDirectory(int parent, const QString &path)
        : descriptor(::fcntl(parent, F_DUPFD_CLOEXEC, 0)) {
        if (descriptor < 0) throw FileError(localError(path));
    }
    ~LocalDirectory() { ::close(descriptor); }
    LocalDirectory(const LocalDirectory &) = delete;
    LocalDirectory &operator=(const LocalDirectory &) = delete;
    int descriptor;
};
std::unique_ptr<LocalDirectory> localParents(int root, const QStringList &names, const QString &path) {
    auto directory = std::make_unique<LocalDirectory>(root, path);
    for (const auto &name : names) directory = std::make_unique<LocalDirectory>(directory->descriptor, name, path);
    return directory;
}
QStringList localEntries(int directory, const QString &path) {
    const int descriptor = ::fcntl(directory, F_DUPFD_CLOEXEC, 0);
    if (descriptor < 0) throw FileError(localError(path));
    DIR *raw = ::fdopendir(descriptor);
    if (!raw) {
        const int code = errno; ::close(descriptor); errno = code; throw FileError(localError(path));
    }
    const auto close=[](DIR *directory) { ::closedir(directory); };
    const std::unique_ptr<DIR, decltype(close)> stream(raw, close);
    QStringList names;
    for (;;) {
        errno = 0;
        const auto *entry = ::readdir(stream.get());
        if (!entry) {
            if (errno) throw FileError(localError(path));
            break;
        }
        const QByteArray encoded(entry->d_name);
        if (encoded == "." || encoded == "..") continue;
        const auto name = QFile::decodeName(encoded);
        if (!SftpClient::safeName(name) || QFile::encodeName(name) != encoded) throw FileError("Invalid filename.");
        if (names.size() >= 200000) throw FileError("Too many items in one transfer (limit 200000).");
        names.append(name);
    }
    names.sort(Qt::CaseSensitive);
    return names;
}
std::unique_ptr<LocalDirectory> uploadRoot(const QStringList &sources, QHash<QString, QStringList> &parents) {
    QHash<QString, QString> directories;
    QString common;
    for (const auto &source : sources) {
        const auto path = QFileInfo(source).absolutePath();
        if (!directories.contains(path)) {
            const auto canonical = QFileInfo(path).canonicalFilePath();
            if (canonical.isEmpty()) throw FileError(localError(path));
            directories.insert(path, canonical);
            if (common.isEmpty()) common = canonical;
            while (canonical != common && !canonical.startsWith(common == "/" ? common : common + '/'))
                common = QFileInfo(common).absolutePath();
        }
    }
    auto root = std::make_unique<LocalDirectory>(common);
    for (const auto &source : sources) {
        const auto relative = QDir(common).relativeFilePath(directories.value(QFileInfo(source).absolutePath()));
        const auto names = relative == "." ? QStringList() : relative.split('/', Qt::SkipEmptyParts);
        for (const auto &name : names) if (!SftpClient::safeName(name)) throw FileError("Invalid filename.");
        parents.insert(source, names);
    }
    return root;
}
bool localDetails(int parent, const QString &name, const QString &path, struct stat &result) {
    if (::fstatat(parent, localName(name).constData(), &result, AT_SYMLINK_NOFOLLOW) == 0) return true;
    if (errno == ENOENT) return false;
    throw FileError(localError(path));
}
std::unique_ptr<LocalDirectory> downloadDirectory(int parent, const QString &name, const QString &path,
                                                 quint32 mode, bool exists) {
    const auto encoded = localName(name);
    if (!exists && ::mkdirat(parent, encoded.constData(), 0700 | (mode & 0077)) != 0)
        throw FileError("Could not create local folder: " + path);
    return std::make_unique<LocalDirectory>(parent, name, path);
}
class LocalDownload {
public:
    LocalDownload(int parent, const QString &path, quint32 mode, std::optional<NativeFile::Stat> approved)
        : m_parent(parent, path), m_path(path), m_name(QFile::encodeName(QFileInfo(path).fileName())), m_approved(approved) {
        struct stat target{};
        const bool exists = localDetails(m_parent.descriptor, QFileInfo(path).fileName(), path, target);
        if (exists != m_approved.has_value() || (exists && (!S_ISREG(target.st_mode) || !NativeFile::sameVersion(target,*m_approved)))) throw FileError("Destination changed during transfer: " + path);
        if (exists && ::faccessat(m_parent.descriptor, m_name.constData(), W_OK, AT_EACCESS) != 0)
            throw FileError(localError(path));
        m_staging = (".nito-download-" + QUuid::createUuid().toString(QUuid::WithoutBraces)).toUtf8();
        if (::mkdirat(m_parent.descriptor, m_staging.constData(), 0700) != 0) throw FileError(localError(path));
        try {
            m_directory = std::make_unique<LocalDirectory>(m_parent.descriptor, QString::fromUtf8(m_staging), path, true);
            if (::fstat(m_directory->descriptor, &m_stage) != 0 || m_stage.st_uid != ::geteuid() || (m_stage.st_mode & 0077))
                throw FileError("Destination changed during transfer: " + path);
            m_stageOwned = true;
            const int flags = ::fcntl(m_directory->descriptor, F_GETFL);
            if (flags < 0) throw FileError(localError(path));
            if ((m_stage.st_mode & 0777) != 0700) {
                int changed = ::fchmod(m_directory->descriptor, 0700);
#ifdef O_PATH
                if (changed != 0 && (flags & O_PATH)) {
#ifdef SYS_fchmodat2
                    changed = int(::syscall(SYS_fchmodat2, m_directory->descriptor, "", 0700, AT_EMPTY_PATH));
                    if (changed != 0 && errno != ENOSYS && errno != EINVAL && errno != EOPNOTSUPP)
                        throw FileError(localError(path));
#endif
                    if (changed != 0) {
                        const auto descriptorPath = QByteArray("/proc/self/fd/") + QByteArray::number(m_directory->descriptor);
                        struct stat linked{};
                        if (::stat(descriptorPath.constData(), &linked) != 0
                            || linked.st_dev != m_stage.st_dev || linked.st_ino != m_stage.st_ino)
                            throw FileError("Destination changed during transfer: " + path);
                        changed = ::chmod(descriptorPath.constData(), 0700);
                    }
                }
#endif
                if (changed != 0) throw FileError(localError(path));
            }
            struct stat secured{};
            if (::fstat(m_directory->descriptor, &secured) != 0 || secured.st_uid != ::geteuid()
                || (secured.st_mode & 0777) != 0700 || secured.st_dev != m_stage.st_dev || secured.st_ino != m_stage.st_ino)
                throw FileError("Destination changed during transfer: " + path);
#ifdef O_PATH
            if (flags & O_PATH) {
                const int readable = ::openat(m_directory->descriptor, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
                if (readable < 0) throw FileError(localError(path));
                ::close(m_directory->descriptor); m_directory->descriptor = readable;
            }
#endif
            const int fd = ::openat(m_directory->descriptor, "file", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0666);
            if (fd < 0) throw FileError(localError(path));
            if (::fstat(fd, &m_file) != 0) {
                const int code = errno; ::close(fd); errno = code; throw FileError(localError(path));
            }
            m_fileOwned = true;
            bool attached = false;
            try { attached = stream.open(fd, QIODevice::WriteOnly, QFileDevice::AutoCloseHandle); }
            catch (...) { if (!stream.isOpen()) ::close(fd); throw; }
            if (!attached) {
                ::close(fd); throw FileError(stream.errorString());
            }
            if (!m_recovery.track(QDir(QFileInfo(path).absolutePath()).filePath(QString::fromUtf8(m_staging)),fd,m_directory->descriptor))
                throw FileError(I18n::text("Could not prepare download recovery."));
            if (::fchmod(fd, (exists ? target.st_mode & 0777 & (mode | 0111) : m_file.st_mode & mode & 0777)) != 0)
                throw FileError(localError(path));
        } catch (...) { cleanup(); throw; }
    }
    ~LocalDownload() { cleanup(); }
    void commit() {
        if (!stream.flush() || NativeFile::syncFile(stream.handle()) != 0) throw FileError(localError(m_path));
        struct stat opened{}, named{}, stage{};
        if (::fstat(stream.handle(), &opened) != 0
            || ::fstatat(m_directory->descriptor, "file", &named, AT_SYMLINK_NOFOLLOW) != 0
            || ::fstat(m_directory->descriptor, &stage) != 0)
            throw FileError(localError(m_path));
        if (!S_ISREG(named.st_mode) || opened.st_dev != m_file.st_dev || opened.st_ino != m_file.st_ino
            || named.st_dev != opened.st_dev || named.st_ino != opened.st_ino
            || stage.st_uid != ::geteuid() || (stage.st_mode & 0077))
            throw FileError("Destination changed during transfer: " + m_path);
        struct stat target{};
        const bool exists = localDetails(m_parent.descriptor, QFileInfo(m_path).fileName(), m_path, target);
        if (exists != m_approved.has_value() || (exists && !NativeFile::sameVersion(target,*m_approved))) throw FileError("Destination changed during transfer: " + m_path);
        const int source = m_directory->descriptor, destination = m_parent.descriptor;
        if (m_approved) {
            if (::renameat(source, "file", destination, m_name.constData()) != 0) throw FileError(localError(m_path));
        } else {
            if (NativeFile::renameExclusive(source,"file",destination,m_name.constData())!=0)
                throw FileError(m_path+"\n"+NativeFile::publishError(errno));
        }
#ifdef Q_OS_LINUX
        const int readable = ::openat(destination, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (readable < 0 && errno == EACCES) {
            LocalDirectory volume(source, m_path);
            cleanup();
            int result;
            do { result = ::syncfs(volume.descriptor); } while (result < 0 && errno == EINTR);
            if (result != 0) throw FileError(localError(m_path));
            return;
        }
        if (readable < 0) throw FileError(localError(m_path));
        cleanup();
#else
        cleanup();
        const int readable = ::openat(destination, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (readable < 0) throw FileError(localError(m_path));
#endif
        const int result = NativeFile::syncDirectory(readable), failure = errno;
        ::close(readable);
        if (result != 0) { errno = failure; throw FileError(localError(m_path)); }
    }
    QFile stream;
private:
    DownloadRecovery m_recovery;
    LocalDirectory m_parent;
    QString m_path;
    QByteArray m_name, m_staging;
    std::optional<NativeFile::Stat> m_approved;
    std::unique_ptr<LocalDirectory> m_directory;
    struct stat m_stage{}, m_file{};
    bool m_stageOwned = false, m_fileOwned = false;
    void cleanup() {
        stream.close();
        if (m_directory && m_stageOwned) {
            struct stat file{};
            if (m_fileOwned && ::fstatat(m_directory->descriptor, "file", &file, AT_SYMLINK_NOFOLLOW) == 0
                && file.st_dev == m_file.st_dev && file.st_ino == m_file.st_ino)
                ::unlinkat(m_directory->descriptor, "file", 0);
            struct stat opened{}, current{};
            if (::fstat(m_directory->descriptor, &opened) == 0
                && opened.st_dev == m_stage.st_dev && opened.st_ino == m_stage.st_ino
                && ::fstatat(m_parent.descriptor, m_staging.constData(), &current, AT_SYMLINK_NOFOLLOW) == 0
                && opened.st_dev == current.st_dev && opened.st_ino == current.st_ino
                && ::fstatat(m_directory->descriptor,"file",&file,AT_SYMLINK_NOFOLLOW)<0 && errno==ENOENT
                && m_recovery.removeMarker(m_directory->descriptor)
                && !::unlinkat(m_parent.descriptor,m_staging.constData(),AT_REMOVEDIR)) {
                m_recovery.finished();
            }
        }
        m_directory.reset();
        m_staging.clear();
    }
};
#endif
}
SftpClient::SftpClient(const Profile &profile, const QProcessEnvironment &environment, std::atomic_bool &cancel, const QString &program)
    : m_cancel(cancel), m_spaceForRoot(profile.user=="root") {
    m_resumeIdentity=QJsonDocument(QJsonObject{{"profile",profile.id},{"host",normalizeHostForSSH(profile.host)},
        {"port",profile.port.toInt()},{"user",profile.user}}).toJson(QJsonDocument::Compact);
    m_connectionProfile=profile;m_connectionProgram=program;
    QObject::connect(&m_process,&QProcess::readyReadStandardOutput,&m_outputContext,[this] { collectOutput(); });
    QObject::connect(&m_process,&QProcess::readyReadStandardError,&m_outputContext,[this] { collectDiagnostics(); });
    startConnection(profile,environment,program);
}
void SftpClient::startConnection(const Profile &profile,const QProcessEnvironment &environment,const QString &program) {
    if (Demo::active()) throw FileError(I18n::text("Not connected"));
    const BackupActivity::Busy busy;
    m_block = 32768; m_requests = 64;
    auto launch = buildSshCommand(profile);
    auto &command = launch.arguments;
    if (command.isEmpty()) throw FileError("Select an available private key.");
    m_knownHosts = std::move(launch.knownHosts);
    command.removeFirst();
    const QString destination = command.takeLast();
    command << "-T" << "-o" << "ClearAllForwardings=yes" << "-o" << "PermitLocalCommand=no"
            << "-o" << "ConnectTimeout=20" << "-o" << "RemoteCommand=none"
#ifndef Q_OS_WIN
            << "-o" << "ControlMaster=no" << "-o" << "ControlPath=none" << "-o" << "ControlPersist=no"
#endif
            << "-o" << "ForkAfterAuthentication=no";
    const QString ssh = program.isEmpty() ? systemSshProgram() : program;
    if (ssh.isEmpty()) throw FileError("Install OpenSSH (ssh) to use the file browser.");
    m_archiveProgram = ssh;
    m_archiveArguments = command + QStringList{destination};
    m_archiveEnvironment = environment;
    command << "-s" << destination << "sftp";
    m_process.setProcessEnvironment(environment);
    bindSshProcess(m_process);
    startSshProcess(m_process,ssh,command,[this] { return !m_cancel.load(); });
    if (!m_process.waitForStarted(5000)) throw FileError(m_process.errorString());
    try {
        send(QByteArray(1, char(1)) + u32(3));
        Reader r{receive(300000)};
        if (r.byte() != 2 || r.number() != 3) throw FileError("This server does not support SFTP version 3.");
        bool limits = false;
        while (r.at < r.b.size()) {
            auto name = r.string(), value = r.string();
            if (name == "posix-rename@openssh.com" && value == "1") m_posixRename = true;
            if (name == "statvfs@openssh.com" && value == "2") m_statvfs = m_fileSystems = true;
            if (name == "limits@openssh.com" && value == "1") limits = true;
        }
        if (limits) readLimits();
    } catch (...) { signalSshProcessGroup(m_process); m_process.kill(); m_process.waitForFinished(1000); throw; }
}
void SftpClient::readLimits() {
    const auto packet = request(200, str("limits@openssh.com"));
    Reader reply{packet};
    if (reply.byte() != 201 || packet.size() != 33) return;
    const auto packetLength = reply.large(), readLength = reply.large(), writeLength = reply.large();
    if (!packetLength || !readLength || !writeLength || packetLength <= 1024) return;
    const auto largest = qMin(qMin(readLength, writeLength), qMin(packetLength - 1024, LargestBlock));
    if (largest <= m_block) return;
    m_block = quint32(largest);
    m_requests = int(qBound<quint64>(16, BytesUnderWay / largest, 64));
}
void SftpClient::reconnectUpload() {
    check();const auto environment=m_archiveEnvironment;
    signalSshProcessGroup(m_process);m_process.kill();m_process.waitForFinished(1000);
    m_buffer.clear();m_diagnostics.clear();m_outstanding.clear();m_spaceRequests.clear();m_ignoredSpaceReplies.clear();
    m_uploadCandidates.clear();m_createdUploads.clear();m_uploadOpenRequests.clear();m_uploadHandles.clear();
    m_uploadDirectoryCandidates.clear();m_uploadDirectories.clear();m_uploadDirectoryRequests.clear();
    m_removedUploads.clear();
    m_protocolUsable=true;m_posixRename=false;m_statvfs=false;m_outputRejected=false;m_hostKeyChanged=false;
    m_fileSystems=false;m_spaceAfterCancel=false;m_openHandles.clear();
    m_archiveProbed=false;m_archiveSupported=false;
    startConnection(m_connectionProfile,environment,m_connectionProgram);
    if(resumeScope()!=m_resumeOptions->scope) throw FileError(I18n::text("Upload state changed. Start the upload again."));
}
SftpClient::~SftpClient() {
    if (m_process.state() != QProcess::NotRunning) {
        signalSshProcessGroup(m_process);
        m_process.kill(); m_process.waitForFinished(1000);
    }
}
bool SftpClient::alive() const { return m_process.state() == QProcess::Running; }
void SftpClient::observeDisconnection(QObject *context, std::function<void()> callback) {
    QObject::connect(&m_process, &QProcess::finished, context, [callback=std::move(callback)] {
        if (callback) callback();
    });
}
void SftpClient::check() {
    if (m_duplicateCleanup ? m_cleanupDeadline.hasExpired() : m_cancel.load()) throw FileError("Operation canceled. Completed files are kept.");
    if (m_hostKeyChanged) throw FileError(QString::fromUtf8(m_diagnostics));
    if (m_outputRejected) throw FileError("Invalid SFTP packet size.");
}
void SftpClient::collectOutput() {
    if (m_outputRejected) return;
    const auto channel = m_process.readChannel(); m_process.setReadChannel(QProcess::StandardOutput);
    while (m_process.bytesAvailable() > 0) {
        const auto room = MaximumBufferedOutput - m_buffer.size();
        const auto bytes = m_process.read(qMin<qsizetype>(65536,room+1));
        if (bytes.isEmpty()) break;
        if (bytes.size() > room) { m_outputRejected = true; break; }
        m_buffer += bytes;
        if (m_buffer.size() >= 4) {
            const auto size = qFromBigEndian<quint32>(m_buffer.constData());
            if (size < 1 || size > quint32(MaximumPacket)) { m_outputRejected = true; break; }
        }
    }
    m_process.setReadChannel(channel);
    if (m_outputRejected) { m_protocolUsable = false; signalSshProcessGroup(m_process); m_process.kill(); }
}
void SftpClient::collectDiagnostics() {
    const auto channel = m_process.readChannel(); m_process.setReadChannel(QProcess::StandardError);
    while (m_process.bytesAvailable() > 0) {
        const auto bytes = m_process.read(65536); if (bytes.isEmpty()) break;
        m_diagnostics = (m_diagnostics + bytes).right(8192);
    }
    m_process.setReadChannel(channel);
    if (!m_hostKeyChanged && SshErrors::hostKeyChanged(QString::fromUtf8(m_diagnostics))) {
        m_hostKeyChanged = true; m_protocolUsable = false;
        signalSshProcessGroup(m_process); m_process.kill();
    }
}
int SftpClient::archiveCommand(const QString &script, const std::function<bool(const QByteArray &)> &consume,
                              QString &diagnostics, int maximum, int stall) {
    check();
    if (sftpOnly()) throw FileError(I18n::text("Not available for an SFTP-only profile."));
    QProcess process;
    process.setProcessEnvironment(m_archiveEnvironment);
    bindSshProcess(process);
    auto arguments = m_archiveArguments;
    arguments << ("exec /bin/sh -c " + shellQuoteArg(script));
    QElapsedTimer elapsed, growth;
    elapsed.start(); growth.start();
    constexpr qsizetype diagnosticLimit = 8192;
    QByteArray stderrTail;
    const auto drain = [&] {
        process.setReadChannel(QProcess::StandardError);
        const auto errors = process.read(65536);
        stderrTail += errors;
        if (stderrTail.size() > 4 * diagnosticLimit)
            stderrTail.remove(0, stderrTail.size() - 4 * diagnosticLimit);
        process.setReadChannel(QProcess::StandardOutput);
        const auto bytes = process.read(65536);
        if (!bytes.isEmpty() && consume && consume(bytes)) growth.restart();
        return !bytes.isEmpty() || !errors.isEmpty();
    };
    try {
        startSshProcess(process, m_archiveProgram, arguments, [this] { return !m_cancel.load() && !sftpOnly(); });
        if (!process.waitForStarted(5000)) { check(); throw FileError(process.errorString()); }
        for (;;) {
            check();
            if (sftpOnly()) throw FileError(I18n::text("Not available for an SFTP-only profile."));
            if (elapsed.elapsed() >= maximum || (stall > 0 && growth.elapsed() >= stall))
                throw FileError("The server archive operation timed out.");
            const bool received = drain();
            if (process.state() == QProcess::NotRunning) { while (drain()) {} break; }
            if (!received) process.waitForReadyRead(50);
        }
        diagnostics = (diagnostics + QString::fromUtf8(stderrTail)).right(diagnosticLimit);
        return process.exitStatus() == QProcess::NormalExit ? process.exitCode() : -1;
    } catch (...) {
        if (process.state() != QProcess::NotRunning) {
            signalSshProcessGroup(process);
            process.kill(); process.waitForFinished(1000);
        }
        throw;
    }
}
bool SftpClient::sftpOnly() const {
    return m_sftpOnlyState ? m_sftpOnlyState->load() : m_connectionProfile.sftpOnly;
}
void SftpClient::setSftpOnlyState(std::shared_ptr<std::atomic_bool> state) {
    m_sftpOnlyState = std::move(state);
}
void SftpClient::setSftpOnly(bool value) {
    if (m_connectionProfile.sftpOnly == value) return;
    m_connectionProfile.sftpOnly = value;
    m_archiveProbed = false;
    m_archiveSupported = false;
}
bool SftpClient::archiveSupported() {
    if (sftpOnly()) return false;
    check();
    if (m_archiveProbed) return m_archiveSupported;
    QByteArray output;
    QString diagnostics;
    const QString script = QStringLiteral(
        "unset TAR_OPTIONS TAPE GZIP BZIP BZIP2 XZ_OPT XZ_DEFAULTS ZSTD_CLEVEL\n"
        "LC_ALL=C\nexport LC_ALL\n"
        "command -v tar >/dev/null 2>&1 && command -v stat >/dev/null 2>&1 && "
        "command -v sleep >/dev/null 2>&1 && command -v rm >/dev/null 2>&1 && "
        "command -v rmdir >/dev/null 2>&1 && "
        "tar cf - -T /dev/null >/dev/null 2>&1 || exit 1\n"
        "if [ \"$(stat -c %s /dev/null 2>/dev/null)\" = 0 ]; then variant=gnu; "
        "elif [ \"$(stat -f %z /dev/null 2>/dev/null)\" = 0 ]; then variant=bsd; else exit 1; fi\n"
        "printf 'NITO_ARCHIVE_SUPPORTED_V1:%s\\n' \"$variant\"");
    const int code = archiveCommand(script, [&output](const QByteArray &bytes) {
        if (output.size() + bytes.size() > 16384) throw FileError("Invalid server archive support reply.");
        output += bytes; return false;
    }, diagnostics, 30000);
    const auto lines = output.split('\n');
    m_archiveBsdStat = lines.contains("NITO_ARCHIVE_SUPPORTED_V1:bsd");
    m_archiveSupported = code == 0 && (m_archiveBsdStat || lines.contains("NITO_ARCHIVE_SUPPORTED_V1:gnu"));
    m_archiveProbed = true;
    return m_archiveSupported;
}
void SftpClient::send(const QByteArray &packet,bool invalidate) {
    check(); if (invalidate) m_protocolUsable=false;
    if(packet.size()>=5 && quint8(packet[0])!=1) {
        Reader r{packet};const auto type=r.byte();const auto id=r.number();
        if(m_outstanding.size()>=64 || m_outstanding.contains(id)) throw FileError("Invalid SFTP reply.");
        m_outstanding.insert(id);
        if(type==3) {
            const auto path=QString::fromUtf8(r.string());
            if(m_uploadCandidates.contains(path)) m_uploadOpenRequests.insert(id,path);
        } else if(type==14) {
            const auto path=QString::fromUtf8(r.string());
            if(m_uploadDirectoryCandidates.contains(path)) m_uploadDirectoryRequests.insert(id,path);
        } else if(type==200 && r.string()=="statvfs@openssh.com") m_spaceRequests.insert(id);
    }
    if (m_process.write(u32(packet.size()) + packet) < 0) throw FileError(m_process.errorString());
}
quint32 SftpClient::nextId() {
    do {++m_id;} while(m_ignoredSpaceReplies.contains(m_id));
    return m_id;
}
QByteArray SftpClient::receive(int timeout, QDeadlineTimer deadline, bool optional) {
    QElapsedTimer elapsed; elapsed.start();
    for (;;) {
        collectOutput(); collectDiagnostics();
        check();
        if (optional && deadline.hasExpired() && alive()) return {};
        if (deadline.hasExpired()) throw FileError("SSH operation timed out.\n" + QString::fromUtf8(m_diagnostics));
        if (m_buffer.size() >= 4) {
            quint32 n = qFromBigEndian<quint32>(m_buffer.constData());
            if (n < 1 || n > quint32(MaximumPacket)) throw FileError("Invalid SFTP packet size.");
            if (m_buffer.size() >= n + 4) {
                auto result = m_buffer.mid(4,n); m_buffer.remove(0,n+4);
                if (quint8(result[0])==101 && result.size()<9) {
                    m_protocolUsable=false;
                    throw FileError("Invalid SFTP reply.");
                }
                if(result.size()>=5 && quint8(result[0])!=2) {
                    const auto id=qFromBigEndian<quint32>(result.constData()+1);
                    if(!m_outstanding.remove(id)) throw FileError("Unexpected SFTP response identifier.");
                    m_spaceRequests.remove(id);
                    const auto path=m_uploadOpenRequests.take(id);
                    if(!path.isEmpty() && quint8(result[0])==102) {
                        Reader opened{result};opened.byte();opened.number();
                        m_uploadHandles.insert(path,opened.string());m_createdUploads.insert(path);
                    }
                    const auto directory=m_uploadDirectoryRequests.take(id);
                    if(!directory.isEmpty() && quint8(result[0])==101 && code(QByteArray(1,char(101))+result.mid(5))==0)
                        m_uploadDirectories.insert(directory);
                }
                if (result.size()>=5 && m_ignoredSpaceReplies.remove(qFromBigEndian<quint32>(result.constData()+1))) {
                    if (quint8(result[0])!=101 && quint8(result[0])!=201) throw FileError("Invalid SFTP reply.");
                    continue;
                }
                return result;
            }
        }
        if (!alive() || elapsed.elapsed() > timeout) {
            QString detail = QString::fromUtf8(m_diagnostics);
            throw FileError((alive() ? "SSH operation timed out.\n" : "SSH connection ended.\n") + detail);
        }

        if (deadline.isForever()) {
            if (m_process.bytesToWrite()) m_process.waitForBytesWritten(50);
            m_process.waitForReadyRead(50);
        } else {
            if (m_process.bytesToWrite()) m_process.waitForBytesWritten(int(qMin<qint64>(50, deadline.remainingTime())));
            const auto remainingTime = deadline.remainingTime();
            if (remainingTime > 0) m_process.waitForReadyRead(int(qMin<qint64>(50, remainingTime)));
        }
    }
}
QByteArray SftpClient::request(quint8 type, const QByteArray &body, QDeadlineTimer deadline) {
    if (m_duplicateCleanup && (deadline.isForever() || deadline.remainingTime()>m_cleanupDeadline.remainingTime())) deadline=m_cleanupDeadline;
    if (!m_protocolUsable) throw FileError("SSH connection cannot be reused.");
    if (deadline.hasExpired()) throw FileError("SSH operation timed out.");
    const auto id = nextId(); send(QByteArray(1,char(type)) + u32(id) + body,true);
    auto packet = receive(60000, deadline); Reader r{packet}; r.byte();
    if (r.number() != id) throw FileError("Unexpected SFTP response identifier.");
    m_protocolUsable = true;
    packet.remove(1,4); return packet;
}
void SftpClient::status(const QByteArray &packet, const QString &path) {
    Reader r{packet}; if (r.byte() != 101) throw FileError("Expected SFTP status.");
    const auto n = r.number(); if (n == 0) return;
    const QString message = QString::fromUtf8(r.string());
    throw FileError(QString(I18n::text("SFTP error %1: %2\n%3")).arg(n).arg(message, path), n);
}
QByteArray SftpClient::handle(quint8 type, const QByteArray &body, QDeadlineTimer deadline) {
    auto packet = request(type, body, deadline); Reader r{packet};
    if (r.byte() == 102) { auto value = r.string(); m_openHandles.insert(value); return value; }
    status(packet); throw FileError("Expected an SFTP file handle.");
}
void SftpClient::closeHandle(const QByteArray &h, QDeadlineTimer deadline) {
    status(request(4,str(h),deadline));
    m_openHandles.remove(h);
    for(auto it=m_uploadHandles.begin();it!=m_uploadHandles.end();) {
        if(it.value()==h) it=m_uploadHandles.erase(it);else ++it;
    }
}
void SftpClient::uploadFinished(const QString &path) {
    m_uploadCandidates.remove(path);m_createdUploads.remove(path);m_uploadHandles.remove(path);
}
bool SftpClient::uploadDirectory(const QString &path,const RemoteEntry &file) {
    RemoteEntry folder;
    return stat(QFileInfo(path).path(),folder) && folder.directory() && !(folder.mode&0077)
        && (!file.hasOwner || (folder.hasOwner && folder.uid==file.uid));
}
void SftpClient::cleanupUploadDirectory(const QString &path) {
    const auto directory=QFileInfo(path).path();
    if(!m_uploadDirectories.contains(directory)) return;
    try {const auto packet=request(15,pathBytes(directory));if(code(packet)!=2) status(packet,directory);} catch(const FileError &) {}
    m_uploadDirectories.remove(directory);m_uploadDirectoryCandidates.remove(directory);
}
void SftpClient::cleanupUploads() {
    if(m_uploadCleanupAttempted || !alive()) return;
    m_uploadCleanupAttempted=true;
    const QScopedValueRollback cleanup(m_duplicateCleanup,true);
    m_cleanupDeadline=QDeadlineTimer(5000,Qt::PreciseTimer);
    m_ignoredSpaceReplies.unite(m_spaceRequests);m_spaceAfterCancel=m_spaceAfterCancel || m_statvfs;m_statvfs=false;
    const auto batch=[this](quint8 type,const QList<QByteArray> &bodies,const std::function<void(qsizetype,int)> &done) {
        QHash<quint32,qsizetype> pending; qsizetype next=0;
        while(next<bodies.size() || !pending.isEmpty()) {
            while(next<bodies.size() && pending.size()<32 && m_outstanding.size()<64) {
                const auto id=nextId(); pending.insert(id,next);
                send(QByteArray(1,char(type))+u32(id)+bodies[next++],true);
            }
            const auto packet=receive(5000,m_cleanupDeadline); Reader reply{packet}; const auto kind=reply.byte(); const auto id=reply.number();
            if(!pending.contains(id)) throw FileError("Unexpected SFTP response identifier.");
            const auto index=pending.take(id);
            done(index,kind==101 ? int(reply.number()) : -1);
        }
        m_protocolUsable=true;
    };
    try {
        while(!(m_outstanding-m_ignoredSpaceReplies).isEmpty()) receive(5000,m_cleanupDeadline);
        m_protocolUsable=true;
        const auto handles=m_uploadHandles.values(); QList<QByteArray> closing;
        for(const auto &handle:handles) closing.append(str(handle));
        batch(4,closing,[&](qsizetype index,int) {
            m_openHandles.remove(handles[index]);
            for(auto it=m_uploadHandles.begin();it!=m_uploadHandles.end();) {
                if(it.value()==handles[index]) it=m_uploadHandles.erase(it); else ++it;
            }
        });
        const auto paths=m_createdUploads.values(); QList<QByteArray> removing;
        for(const auto &path:paths) removing.append(pathBytes(path));
        batch(13,removing,[&](qsizetype index,int code) {
            if(code==0 || code==2) {m_removedUploads.insert(paths[index]); uploadFinished(paths[index]);}
        });
        const auto directories=m_uploadDirectories.values(); QList<QByteArray> folders;
        for(const auto &directory:directories) folders.append(pathBytes(directory));
        batch(15,folders,[&](qsizetype index,int code) {
            if(code==0 || code==2) {m_uploadDirectories.remove(directories[index]); m_uploadDirectoryCandidates.remove(directories[index]);}
        });
    } catch(const FileError &) {m_protocolUsable=false;}
}
static bool transferReply(quint8 type, const QByteArray &packet) {
    if (packet.isEmpty()) return false;
    Reader reader{packet,1};
    const auto kind=quint8(packet.at(0));
    if (kind==101) {
        const auto result=reader.number();
        reader.string();
        reader.string();
        if ((type==4 && result!=0) || (result>=5 && result<=7)) return false;
        if (!result && (type==3 || type==5 || type==7 || type==8)) return false;
    } else if (type==3 && kind==102) {
        const auto size=reader.number();
        return size && size<=256 && size==quint32(packet.size()-reader.at);
    } else if (type==5 && kind==103) {
        return reader.number()==quint32(packet.size()-5);
    } else if ((type==7 || type==8) && kind==105) {
        reader.attributes();
    } else if (type==200 && kind==201) {
        return packet.size()==89;
    } else return false;
    return reader.at==packet.size();
}

bool SftpClient::drainTransfer(const std::function<bool(quint32,const QByteArray &)> &accept, QDeadlineTimer deadline) {
    m_protocolUsable=false;
    if (!alive() || m_outputRejected || m_hostKeyChanged) return false;
    try {
        while (!(m_outstanding-m_ignoredSpaceReplies).isEmpty()) {
            auto packet=receive(5000,deadline);
            Reader reader{packet,1};
            const auto id=reader.number();
            packet.remove(1,4);
            if (!accept(id,packet)) return false;
        }
    } catch (const FileError &) { return false; }
    m_protocolUsable=alive() && m_buffer.isEmpty() && !m_outputRejected && !m_hostKeyChanged;
    return m_protocolUsable;
}

void SftpClient::drainWrites() {
    drainTransfer([](quint32,const QByteArray &next) { return transferReply(6,next); },QDeadlineTimer(5000));
}

QByteArray SftpClient::uploadBlock(QFile &input,quint64 remaining,const QString &local) {
    const auto data=input.read(m_block);
    if (input.error()==QFileDevice::NoError && quint64(data.size())<=remaining) return data;
    if (!m_protocolUsable) drainWrites();
    if (input.error()!=QFileDevice::NoError) throw FileError(input.errorString());
    throw FileError("Source file changed during upload: "+local);
}

void SftpClient::writeStatus(const QByteArray &packet,const QString &path) {
    if (code(packet)!=0 && transferReply(6,packet)) drainWrites();
    status(packet,path);
}

bool SftpClient::settleAfterCancel() {
    if(!alive() || m_outputRejected || m_hostKeyChanged) return false;
    const QScopedValueRollback cleanup(m_duplicateCleanup,true);
    m_cleanupDeadline=QDeadlineTimer(5000,Qt::PreciseTimer);
    try {
        while(!(m_outstanding-m_ignoredSpaceReplies).isEmpty()) receive(5000,m_cleanupDeadline);
        if(!m_buffer.isEmpty()) return false;
        m_protocolUsable=true;
        for(const auto &handle:QList<QByteArray>(m_openHandles.cbegin(),m_openHandles.cend())) closeHandle(handle,m_cleanupDeadline);
    } catch(const FileError &) {m_protocolUsable=false; return false;}
    if(!idle()) return false;
    if(m_spaceAfterCancel) {m_statvfs=m_fileSystems; m_spaceAfterCancel=false;}
    return true;
}
QString SftpClient::canceledText() const {
    auto text=I18n::text("Canceled");
    auto remains=m_createdUploads.values()+m_uploadDirectories.values()+m_uploadOpenRequests.values()+m_uploadDirectoryRequests.values();
    remains.sort(); remains.removeDuplicates();
    for(const auto &path:remains) text+="\nIncomplete upload may remain at: "+path;
    return text;
}
void SftpClient::verifyUploadSpace(const QByteArray &packet,const QString &path,quint64 required) {
    Reader reply{packet}; const auto type=reply.byte();
    if(type==101) {
        const auto status=reply.number(); reply.string(); reply.string();
        if(reply.at!=reply.b.size() || !status) throw FileError("Invalid SFTP reply.");
        if(status==8) m_statvfs=m_fileSystems=false;
        return;
    }
    if(type!=201 || packet.size()!=89) throw FileError("Invalid SFTP reply.");
    const auto block=reply.large(),unit=reply.large(),blocks=reply.large(),free=reply.large(),available=reply.large();
    for(int field=0;field<6;++field) reply.large();
    if(!block || !unit || free>blocks || available>free) {m_statvfs=false;return;}
    const auto count=m_spaceForRoot ? free : available;
    if(count>std::numeric_limits<quint64>::max()/unit || count*unit>=required) return;
    const auto size=[](quint64 bytes) {return QStringLiteral("%1 (%2 B)").arg(BrowserPreferences::sizeText(bytes),QString::number(bytes));};
    throw FileError(I18n::text("Not enough space on the server.\nRequired: %1\nAvailable: %2\n%3").arg(size(required),size(count*unit),path));
}
qsizetype SftpClient::requestRoom(int window) {
    const auto room = qMin<qsizetype>(window, 64 - m_ignoredSpaceReplies.size());
    if (room < 1) { m_protocolUsable = false; throw FileError("The SFTP server left too many requests unanswered. Connect again."); }
    return room;
}
void SftpClient::checkUploadSpace(const QString &path,quint64 required,bool force) {
    if(!m_statvfs || (!force && required<=SpaceCheckThreshold)) return;
    check(); if(!m_protocolUsable) throw FileError("SSH connection cannot be reused.");
    const auto id=nextId();
    send(QByteArray(1,char(200))+u32(id)+str("statvfs@openssh.com")+pathBytes(QFileInfo(path).path()),true);
    auto packet=receive(60000,QDeadlineTimer(SpaceCheckMilliseconds,Qt::PreciseTimer),true);
    if(packet.isEmpty()) {
        m_ignoredSpaceReplies.insert(id); m_statvfs=false; m_protocolUsable=true; return;
    }
    Reader reply{packet}; reply.byte();
    if(reply.number()!=id) throw FileError("Unexpected SFTP response identifier.");
    m_protocolUsable=true; packet.remove(1,4); verifyUploadSpace(packet,path,required);
}
QByteArray SftpClient::resumeScope() const {
    if(!m_knownHosts) return {};
    const auto fd=NativeFile::openRead(*m_knownHosts);
    if(fd<0) return {};
    QFile file;attachFile(file,fd,QIODevice::ReadOnly);
    if(file.size()<=0 || file.size()>256*1024) return {};
    const auto bytes=file.readAll();
    if(file.error()!=QFileDevice::NoError) return {};
    return QCryptographicHash::hash(m_resumeIdentity+'\0'+bytes,QCryptographicHash::Sha256);
}
void SftpClient::prepareUploadResume(UploadResume::Options &options) {
    options.scope=resumeScope();options.records.clear();
    if(!options.directory.isEmpty() && !options.scope.isEmpty()) {
        try {options.records=UploadResume::Ticket::keys(options.directory,m_cancel);}
        catch(...) {options.recovery=true;throw FileError(I18n::text("Canceled"));}
    }
}
bool SftpClient::pendingUpload(const QString &path) const {
    return m_resumeOptions && m_resumeOptions->records.contains(UploadResume::key(m_resumeOptions->scope,path));
}
QByteArray SftpClient::uploadDigest(QFile &input,quint64 size,const QString &path) {
    QElapsedTimer elapsed;elapsed.start();
    const auto finish=qScopeGuard([&] {m_resumeOptions->waitingMilliseconds+=elapsed.elapsed();});
    const auto update=[&](quint64 done) {
        if(m_resumeOptions->progress) m_resumeOptions->progress(UploadResume::Stage::Preparing,path,done,size);
    };
    if(!input.seek(0)) throw FileError(input.errorString());
    const std::unique_ptr<EVP_MD_CTX,void(*)(EVP_MD_CTX *)> hash(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    if(!hash || EVP_DigestInit_ex(hash.get(),EVP_sha256(),nullptr)!=1) throw FileError(I18n::text("Operation failed"));
    quint64 offset=0;update(0);
    while(offset<size) {
        check();const auto bytes=input.read(qMin<quint64>(1024*1024,size-offset));
        if(bytes.isEmpty() || input.error()!=QFileDevice::NoError) throw FileError(localError(path));
        if(EVP_DigestUpdate(hash.get(),bytes.constData(),size_t(bytes.size()))!=1) throw FileError(I18n::text("Operation failed"));
        offset+=bytes.size();update(offset);
    }
    if(!input.seek(0)) throw FileError(input.errorString());
    QByteArray digest(EVP_MAX_MD_SIZE,Qt::Uninitialized);unsigned int length=0;
    if(EVP_DigestFinal_ex(hash.get(),reinterpret_cast<unsigned char *>(digest.data()),&length)!=1 || length!=32) throw FileError(I18n::text("Operation failed"));
    digest.truncate(int(length));
    return digest;
}
void SftpClient::verifyUpload(const QByteArray &handleValue,QFile &input,quint64 size,const QString &path,bool complete) {
    QElapsedTimer elapsed;elapsed.start();
    const auto finish=qScopeGuard([&] {m_resumeOptions->waitingMilliseconds+=elapsed.elapsed();});
    const auto stage=complete?UploadResume::Stage::Verifying:UploadResume::Stage::Checking;
    const auto update=[&](quint64 done) {if(m_resumeOptions->progress) m_resumeOptions->progress(stage,path,done,size);};
    struct Read {quint64 offset=0;quint32 size=0;};
    QHash<quint32,Read> pending;
    quint64 issued=0,received=0;
    const auto issue=[&](quint64 offset,quint32 count) {
        const auto id=nextId();pending.insert(id,{offset,count});
        send(QByteArray(1,char(5))+u32(id)+str(handleValue)+u64(offset)+u32(count),true);
    };
    update(0);
    SftpTransferWindow window(m_requests,m_block,MaximumBufferedOutput);
    while(received<size) {
        while(issued<size && pending.size()<requestRoom(window.requests())) {
            const auto count=quint32(qMin<quint64>(m_block,size-issued));issue(issued,count);issued+=count;
        }
        auto packet=receive();Reader envelope{packet};const auto type=envelope.byte();const auto id=envelope.number();
        if(!pending.contains(id)) throw FileError("Unexpected SFTP response identifier.");
        const auto part=pending.take(id);packet.remove(1,4);Reader reply{packet};reply.byte();
        if(type!=103) {status(packet,path);throw FileError(I18n::text("Could not verify the upload."));}
        const auto bytes=reply.string();
        if(bytes.isEmpty() || bytes.size()>part.size || reply.at!=packet.size()) throw FileError("Invalid SFTP data reply.");
        if(!input.seek(qint64(part.offset)) || input.read(bytes.size())!=bytes)
            throw FileError(I18n::text("Could not verify the upload."));
        received+=bytes.size();
        window.confirmed(quint64(bytes.size()),size-received);
        if(quint32(bytes.size())<part.size) issue(part.offset+bytes.size(),part.size-quint32(bytes.size()));
        if(pending.isEmpty()) m_protocolUsable=true;
        update(received);
    }
    if(!pending.isEmpty())
        throw FileError(I18n::text("Could not verify the upload."));
    m_protocolUsable=true;
}
void SftpClient::uploadResumable(QFile &input,const QString &local,const QString &remote,const Progress &progress,
                                 bool replace,quint32 permissions,const NativeFile::Stat &source,const RemoteEntry *approved) {
    m_uploadCleanupAttempted=false;
    QElapsedTimer attempt;attempt.start();const auto waitingAtStart=m_resumeOptions->waitingMilliseconds;
    UploadResume::Ticket ticket(m_resumeOptions->directory,m_resumeOptions->scope,remote,m_cancel);
    m_resumeOptions->recovery|=ticket.present;
    QString temporary;QByteArray handleValue;bool resumed=false,created=false,committed=false;
    RemoteEntry beforeTarget;bool targetExists=false;quint64 credited=0;
    const auto attributes=[&](const QByteArray &value) {
        const auto packet=request(8,str(value));Reader reply{packet};
        if(reply.byte()!=105) {status(packet,temporary);throw FileError("Invalid file attributes reply.");}
        return reply.attributes();
    };
    const auto privateFile=[&](const RemoteEntry &entry) {
        return entry.regular() && entry.hasSize && entry.hasOwner
            && entry.uid==ticket.record.uid && entry.gid==ticket.record.gid && !(entry.mode&0022)
            && (!(entry.mode&0077) || entry.size==ticket.record.size);
    };
    try {
        quint64 start=0;RemoteEntry partial;targetExists=stat(remote,beforeTarget);
        if(targetExists!=replace || (targetExists && !beforeTarget.regular()) || (targetExists && approved && !beforeTarget.sameVersion(*approved)))
            throw FileError("Destination changed during transfer: "+remote);
        if(ticket.present) {
            temporary=ticket.record.temporary;
            const bool exists=stat(temporary,partial);
            if(!exists) {
                RemoteEntry folder;const auto directory=QFileInfo(temporary).path();
                if(stat(directory,folder) && folder.directory() && folder.hasOwner && folder.uid==ticket.record.uid && !(folder.mode&0077)) {
                    m_uploadDirectories.insert(directory);cleanupUploadDirectory(temporary);
                }
                m_removedUploads.insert(temporary);
            }
            else {
                if(!privateFile(partial) || !uploadDirectory(temporary,partial)) throw FileError(I18n::text("Could not verify the upload."));
                m_uploadDirectories.insert(QFileInfo(temporary).path());
                m_createdUploads.insert(temporary);m_uploadCandidates.insert(temporary);
            }
            QElapsedTimer elapsed;elapsed.start();
            const auto choice=m_resumeOptions->restarting?UploadResume::Choice::Restart:
                m_resumeOptions->choose?m_resumeOptions->choose(remote,partial.size,ticket.record.size):UploadResume::Choice::Cancel;
            m_resumeOptions->waitingMilliseconds+=elapsed.elapsed();
            if(choice==UploadResume::Choice::Cancel || m_cancel.load()) {
                m_cancel.store(true);cleanupUploads();
                if(m_removedUploads.contains(temporary)) {try {ticket.erase();} catch(const std::exception &) {}}
                throw FileError(canceledText());
            }
            if(choice==UploadResume::Choice::Restart || !exists) {
                if(exists) {
                    const auto packet=request(13,pathBytes(temporary));if(code(packet)!=2) status(packet,temporary);
                    uploadFinished(temporary);cleanupUploadDirectory(temporary);
                }
                ticket.erase();temporary.clear();
            } else resumed=true;
        }
        const auto digest=uploadDigest(input,quint64(source.st_size),local);
        if(!unchanged(input.handle(),source)) throw FileError("Source file changed during upload: "+local);
        if(resumed) {
            if(partial.size>ticket.record.size || ticket.record.size!=quint64(source.st_size) || ticket.record.digest!=digest)
                throw FileError(I18n::text("The source file changed. Choose Start over."));
            handleValue=handle(3,pathBytes(temporary)+u32(partial.size==quint64(source.st_size)?1:1|2)+u32(0));
            const auto opened=attributes(handleValue);
            if(!privateFile(opened) || !opened.sameVersion(partial)) throw FileError(I18n::text("Could not verify the upload."));
            verifyUpload(handleValue,input,partial.size,local,partial.size==quint64(source.st_size));
            if(!attributes(handleValue).sameVersion(opened) || !unchanged(input.handle(),source))
                throw FileError(I18n::text("Could not verify the upload."));
            start=partial.size;
            m_resumeOptions->reusedBytes+=start;credited=start;
        } else {
            checkUploadSpace(remote,quint64(source.st_size));
            const auto directory=remote+".nito-part-"+QUuid::createUuid().toString(QUuid::WithoutBraces);
            m_uploadDirectoryCandidates.insert(directory);mkdir(directory,0700);
            temporary=join(directory,"file-"+QUuid::createUuid().toString(QUuid::WithoutBraces));m_uploadCandidates.insert(temporary);
            handleValue=handle(3,pathBytes(temporary)+u32(1|2|8|32)+u32(4)+u32(0600));created=true;
            const auto opened=attributes(handleValue);
            RemoteEntry named;
            if(!uploadDirectory(temporary,opened) || !stat(temporary,named) || !named.sameVersion(opened))
                throw FileError(I18n::text("Could not verify the upload."));
            if(quint64(source.st_size)>UploadResume::MinimumBytes && opened.regular() && opened.hasSize && !opened.size && opened.hasOwner && !(opened.mode&0077))
                ticket.save({temporary,QFileInfo(local).absoluteFilePath(),digest,quint64(source.st_size),opened.uid,opened.gid});
        }
        if(resumed && start<quint64(source.st_size)) checkUploadSpace(remote,quint64(source.st_size)-start,true);
        if(!input.seek(qint64(start))) throw FileError(input.errorString());
        quint64 issued=start,offset=start;QHash<quint32,quint64> pending;bool eof=false;progress(local,start,source.st_size);
        SftpTransferWindow window(m_requests,m_block,MaximumBufferedOutput);
        while(!eof || !pending.isEmpty()) {
            while(!eof && pending.size()<requestRoom(window.requests())) {
                check();const auto bytes=uploadBlock(input,quint64(source.st_size)-issued,local);
                if(bytes.isEmpty()) {eof=true;break;}
                const auto id=nextId();pending.insert(id,bytes.size());
                send(uploadPacket(id,handleValue,issued,bytes),true);issued+=bytes.size();
            }
            if(pending.isEmpty()) break;
            auto packet=receive();Reader reply{packet};reply.byte();const auto id=reply.number();
            if(!pending.contains(id)) throw FileError("Unexpected SFTP response identifier.");
            const auto bytes=pending.take(id);
            offset+=bytes;packet.remove(1,4);writeStatus(packet,temporary);
            window.confirmed(bytes,quint64(source.st_size)-offset);
            if(pending.isEmpty()) m_protocolUsable=true;
            progress(local,offset,source.st_size);
        }
        if(offset!=quint64(source.st_size) || !unchanged(input.handle(),source)) throw FileError("Source file changed during upload: "+local);
        if(resumed && start<quint64(source.st_size)) verifyUpload(handleValue,input,quint64(source.st_size),local,true);
        const auto current=attributes(handleValue);RemoteEntry named,latestTarget;
        if(!current.regular() || !current.hasSize || current.size!=quint64(source.st_size)
            || !uploadDirectory(temporary,current) || !stat(temporary,named) || !named.sameVersion(current) || !unchanged(input.handle(),source))
            throw FileError(I18n::text("Could not verify the upload."));
        if(stat(remote,latestTarget)!=targetExists || (targetExists && !latestTarget.sameVersion(beforeTarget)))
            throw FileError("Destination changed during transfer: "+remote);
        try {status(request(10,str(handleValue)+replacementAttributes(replace,beforeTarget,replace?replacementMode(source.st_mode,permissions):source.st_mode&permissions&0666)),temporary);}
        catch(const FileError &error) {if(error.statusCode!=0 && replace && beforeTarget.hasOwner) throw FileError(ownerRefused(remote),error.statusCode); throw;}
        closeHandle(handleValue);handleValue.clear();
        if(replace) status(request(200,str("posix-rename@openssh.com")+pathBytes(temporary)+pathBytes(remote)),remote);
        else { status(request(18,pathBytes(temporary)+pathBytes(remote)),remote); noteNewUpload(remote,false); }
        committed=true;uploadFinished(temporary);cleanupUploadDirectory(temporary);
        if(ticket.present) {try {ticket.erase();} catch(const std::exception &) {}}
    } catch(const std::exception &failure) {
        if(m_cancel.load()) {
            cleanupUploads();
            if(m_removedUploads.contains(temporary) && ticket.present) {try {ticket.erase();} catch(const std::exception &) {}}
            throw FileError(canceledText());
        }
        if(resumed && !committed && !m_resumeOptions->restarting) {
            cleanupUploads();
            if(!alive() || !m_protocolUsable) reconnectUpload();
            RemoteEntry latest;
            if(stat(remote,latest)!=targetExists || (targetExists && !latest.sameVersion(beforeTarget)))
                throw FileError("Destination changed during transfer: "+remote);
            m_resumeOptions->reusedBytes-=qMin(credited,m_resumeOptions->reusedBytes);
            m_resumeOptions->waitingMilliseconds+=qMax<qint64>(0,attempt.elapsed()-(m_resumeOptions->waitingMilliseconds-waitingAtStart));
            NativeFile::Stat latestSource{};
            if(NativeFile::stat(input.handle(),&latestSource) || !NativeFile::regular(latestSource.st_mode) || latestSource.st_size<0)
                throw FileError(localError(local));
            progress(local,0,latestSource.st_size);
            const QScopedValueRollback restart(m_resumeOptions->restarting,true);ticket.release();
            uploadResumable(input,local,remote,progress,replace,permissions,latestSource,approved);return;
        }
        if(created && alive() && m_protocolUsable) {
            if(!handleValue.isEmpty()) {try {closeHandle(handleValue);} catch(const FileError &) {}}
            try {status(request(13,pathBytes(temporary)),temporary);uploadFinished(temporary);cleanupUploadDirectory(temporary);if(ticket.present) ticket.erase();} catch(const std::exception &) {}
        }
        if(created && m_resumeOptions->recovery) {
            cleanupUploads();
            if(m_removedUploads.contains(temporary) && ticket.present) {try {ticket.erase();} catch(const std::exception &) {}}
        }
        if(!m_protocolUsable) {signalSshProcessGroup(m_process);m_process.kill();m_process.waitForFinished(1000);}
        throw FileError(QString::fromUtf8(failure.what())+(!committed && m_createdUploads.contains(temporary)?"\nIncomplete upload may remain at: "+temporary:QString()));
    }
}
QString SftpClient::realPath(const QString &path, QDeadlineTimer deadline) {
    auto packet = request(16,pathBytes(path),deadline); Reader r{packet};
    if (r.byte() != 104) { status(packet,path); throw FileError("Invalid SFTP path reply."); }
    if (r.number() != 1) throw FileError("Invalid SFTP path reply.");
    auto raw = r.string(); auto result = QString::fromUtf8(raw);
    if (!result.startsWith('/') || result.toUtf8() != raw || result.contains(QChar::Null)) throw FileError("Unsupported server path encoding.");
    return result;
}
bool SftpClient::safeName(const QString &s) { return NativeFile::safeComponent(s); }
QString SftpClient::join(const QString &p, const QString &name) {
    if (!safeName(name)) throw FileError("Unsafe filename received from server.");
    return p == "/" ? p + name : p + "/" + name;
}
QVector<RemoteEntry> SftpClient::list(const QString &path, QDeadlineTimer deadline) {
    QVector<RemoteEntry> result; QSet<QString> names; qsizetype nameBytes=0;
    listEntries(path,[&](const RemoteEntry &entry) {
        if(result.size()>=100000) throw FileError("Folder contains too many entries (limit 100000).");
        const auto size=entry.name.toUtf8().size();
        if(size>MaximumDirectoryNames-nameBytes || names.contains(entry.name)) throw FileError("Invalid folder reply.");
        nameBytes+=size; names.insert(entry.name); result.append(entry);
    },deadline);
    return result;
}
void SftpClient::listEntries(const QString &path,const std::function<void(const RemoteEntry &)> &visit,QDeadlineTimer deadline) {
    const auto h = handle(11,pathBytes(path),deadline);
    try {
        for (;;) {
            auto packet = request(12,str(h),deadline); if (code(packet) == 1) break;
            Reader r{packet}; if (r.byte() != 104) { status(packet,path); throw FileError("Invalid folder reply."); }
            auto count = r.number();
            if (!count || count>quint32(packet.size()/12)) throw FileError("Invalid folder reply.");
            QSet<QString> names;
            while (count--) {
                auto raw = r.string();
                if (raw.size() > 4096) throw FileError("Invalid folder reply.");
                const auto name = QString::fromUtf8(raw); r.string(); auto entry = r.attributes();
                if (name == "." || name == "..") continue;
                if (name.toUtf8() != raw || !safeName(name)) throw FileError("Unsupported or unsafe filename received from server.");
                if (names.contains(name)) throw FileError("Invalid folder reply.");
                names.insert(name);
                entry.name = name; visit(entry);
            }
        }
        closeHandle(h,deadline);
    } catch (...) {
        if (!m_cancel.load() && alive() && m_protocolUsable) {
            try { closeHandle(h,deadline); }
            catch (...) { m_protocolUsable = false; }
        }
        throw;
    }
}
bool SftpClient::stat(const QString &path, RemoteEntry &result, QDeadlineTimer deadline) {
    auto packet = request(7,pathBytes(path),deadline); if (code(packet) == 2) return false;
    Reader r{packet}; if (r.byte() != 105) { status(packet,path); throw FileError("Invalid file attributes reply."); }
    result = r.attributes(); return true;
}
QVector<SftpClient::FileStatus> SftpClient::statMany(const QStringList &paths) {
    if (!m_protocolUsable) throw FileError("SSH connection cannot be reused.");
    QVector<FileStatus> results(paths.size());
    QHash<quint32,qsizetype> pending;
    qsizetype next=0;
    try {
        while (next<paths.size() || !pending.isEmpty()) {
            while (next<paths.size() && pending.size()<64-m_ignoredSpaceReplies.size()) {
                check(); const auto id=nextId();
                if (pending.contains(id)) throw FileError("Duplicate SFTP request identifier.");
                m_protocolUsable=false; pending.insert(id,next);
                send(QByteArray(1,char(7))+u32(id)+pathBytes(paths[next++]));
            }
            auto packet=receive(); Reader envelope{packet}; envelope.byte(); const auto id=envelope.number();
            if (!pending.contains(id)) throw FileError("Unexpected SFTP response identifier.");
            const auto index=pending.take(id); packet.remove(1,4);
            if (code(packet)==2) continue;
            Reader reader{packet};
            if (reader.byte()!=105) {
                if (transferReply(7,packet))
                    drainTransfer([&](quint32 id,const QByteArray &next) { return pending.remove(id) && transferReply(7,next); },QDeadlineTimer(5000));
                status(packet,paths[index]);
                throw FileError("Invalid file attributes reply.");
            }
            results[index].entry=reader.attributes(); results[index].exists=true;
        }
        m_protocolUsable=true;
    } catch (...) {
        if (!m_protocolUsable) {
            signalSshProcessGroup(m_process);
            m_process.kill(); m_process.waitForFinished(1000);
        }
        throw;
    }
    return results;
}
void SftpClient::noteNewUpload(const QString &path, bool directory) { if (m_collectNewUploads) m_newUploads.append({path,directory}); }

void SftpClient::inheritFolderRights() {
    const auto created = std::exchange(m_newUploads,{});
    if (created.isEmpty()) return;
    QStringList paths; for (const auto &entry : created) paths.append(entry.first);
    const auto states = statMany(paths);
    QHash<QString,RemoteEntry> folders; QSet<quint32> refusedGroups;
    for (qsizetype index = 0; index < created.size(); ++index) {
        const auto &path = created[index].first; const bool directory = created[index].second;
        if (!states[index].exists) continue;
        auto entry = states[index].entry;
        if (directory ? !entry.directory() : !entry.regular()) continue;
        auto parent = path.left(path.lastIndexOf('/')); if (parent.isEmpty()) parent = QStringLiteral("/");
        if (!folders.contains(parent)) { RemoteEntry folder; folders.insert(parent,stat(parent,folder) ? folder : RemoteEntry{}); }
        const auto folder = folders.value(parent);
        if (!folder.directory() || (folder.mode & 0002)) { if (directory) folders.insert(path,entry); continue; }
        const quint32 mode = (entry.mode & 07700) | (entry.mode & folder.mode & 0077);
        const bool group = entry.hasOwner && folder.hasOwner && entry.gid != folder.gid && !refusedGroups.contains(folder.gid);
        bool changedGroup = false;
        if (group) {
            try { status(request(9,pathBytes(path)+u32(2|4)+u32(entry.uid)+u32(folder.gid)+u32(mode)),path); entry.gid = folder.gid; changedGroup = true; }
            catch (const FileError &) { refusedGroups.insert(folder.gid); }
        }
        if (!changedGroup && mode != (entry.mode & 07777)) {
            try { status(request(9,pathBytes(path)+u32(4)+u32(mode)),path); } catch (const FileError &) { if (directory) folders.insert(path,entry); continue; }
        }
        entry.mode = (entry.mode & ~quint32(07777)) | mode;
        if (directory) folders.insert(path,entry);
    }
}

void SftpClient::chmod(const QString &path, quint32 mode) {
    RemoteEntry e; if (!stat(path,e) || (!e.regular() && !e.directory())) throw FileError("Permissions can only be changed on regular files and directories: " + path);
    status(request(9,pathBytes(path) + u32(4) + u32(mode & 07777)),path);
}
void SftpClient::chown(const QString &path, quint32 uid, quint32 gid) {
    RemoteEntry e;
    if (!stat(path,e) || (!e.regular() && !e.directory()) || !e.hasOwner)
        throw FileError("Could not change owner of this item: " + path);
    if (uid == ~0U || gid == ~0U) throw FileError("Invalid owner or group ID.");
    status(request(9,pathBytes(path) + u32(2) + u32(uid) + u32(gid)),path);
}
void SftpClient::createDirectory(const QString &path) {
    if (!path.startsWith('/') || !safeName(path.section('/', -1))) throw FileError("Invalid filename.");
    requireNewTarget(path, true);
    try { status(request(14, pathBytes(path) + u32(4) + u32(0755)), path); }
    catch (const FileError &failure) { checkCreationFailure(path, true, failure); throw; }
}
void SftpClient::requireNewTarget(const QString &path, bool folder) {
    RemoteEntry existing;
    if (stat(path, existing)) throw FileError(I18n::text(folder && existing.directory()
        ? "Folder already exists: " : "A file or folder with this name already exists: ") + path, FileError::AlreadyExistsStatus);
}
void SftpClient::checkCreationFailure(const QString &path, bool folder, const FileError &failure) {
    if ((failure.statusCode != 4 && failure.statusCode != FileError::AlreadyExistsStatus)
        || m_cancel.load() || !alive() || !protocolUsable()) return;
    try { requireNewTarget(path, folder); }
    catch (const FileError &probe) {
        if (probe.statusCode == FileError::AlreadyExistsStatus || m_cancel.load() || !alive() || !protocolUsable()) throw;
    }
}
QByteArray SftpClient::readSmallFile(const QString &path, qsizetype maximum, QDeadlineTimer deadline) {
    if (maximum < 1 || maximum > 1024 * 1024) throw FileError("Invalid file size limit.");
    return readLimitedFile(path, maximum, deadline);
}
QByteArray SftpClient::readFirstLine(const QString &path, qsizetype maximum, QDeadlineTimer deadline) {
    if (maximum < 1 || maximum > 1024 * 1024) throw FileError("Invalid file size limit.");
    return readLimitedFile(path, maximum, deadline, true);
}
QByteArray SftpClient::readLimitedFile(const QString &path, qsizetype maximum, QDeadlineTimer deadline, bool firstLine) {
    const auto h = handle(3,pathBytes(path)+u32(1)+u32(0),deadline);
    QByteArray result;
    try {
        for (;;) {
            const auto wanted = firstLine ? qMin<qsizetype>(1024, maximum - result.size()) : 32768;
            if (wanted <= 0) throw FileError("File is empty or too large: "+path);
            auto packet = request(5,str(h)+u64(result.size())+u32(quint32(wanted)),deadline);
            if (code(packet)==1) break;
            Reader r{packet}; if (r.byte()!=103) { status(packet,path); throw FileError("Invalid SFTP data reply."); }
            const auto data=r.string();
            if (data.isEmpty() || data.size() > maximum - result.size() || (firstLine && data.size() > wanted))
                throw FileError("File is empty or too large: "+path);
            result+=data;
            if (firstLine) {
                const auto end = result.indexOf('\n');
                if (end >= 0) { result.truncate(end + 1); break; }
            }
        }
        closeHandle(h,deadline); return result;
    } catch (...) {
        if (!m_cancel.load() && alive() && m_protocolUsable) {
            try { closeHandle(h,deadline); }
            catch (...) { m_protocolUsable = false; }
        }
        throw;
    }
}
QByteArray SftpClient::readEditorFile(const QString &path, QDeadlineTimer deadline, qsizetype maximum, RemoteEntry *snapshot, const Progress &progress) {
    return readVerifiedFile(path, deadline, maximum, snapshot, true, progress);
}
QByteArray SftpClient::readImageFile(const QString &path, QDeadlineTimer deadline, qsizetype maximum, RemoteEntry *snapshot, const Progress &progress) {
    if (maximum < 0 || maximum > 64 * 1024 * 1024) throw FileError(I18n::text("File is unreadable or too large."));
    return readVerifiedFile(path, deadline, maximum, snapshot, false, progress);
}
QByteArray SftpClient::readVerifiedFile(const QString &path, QDeadlineTimer deadline, qsizetype maximum, RemoteEntry *snapshot, bool validateText, const Progress &progress) try {
    if (maximum < 0) throw FileError(I18n::text("File is unreadable or too large."));
    RemoteEntry before;
    if (!stat(path, before, deadline) || !before.regular())
        throw FileError(I18n::text(validateText ? "Editor opens only regular UTF-8 text files." : "Editor opens only regular image files."));
    if (before.size >= quint64(std::numeric_limits<qsizetype>::max()) || before.size > quint64(maximum))
        throw FileError(I18n::text("File is unreadable or too large."));
    const auto same = [&before](const RemoteEntry &other) {
        return other.regular() && before.size == other.size && before.mode == other.mode && before.modified == other.modified
            && before.hasOwner == other.hasOwner && (!before.hasOwner || (before.uid == other.uid && before.gid == other.gid));
    };
    const auto h = handle(3, pathBytes(path) + u32(1) + u32(0), deadline);
    bool opened = true;
    try {
        const auto verify = [&] {
            const auto packet = request(8, str(h), deadline); Reader reader{packet};
            if (reader.byte() != 105) { status(packet, path); throw FileError("Invalid file attributes reply."); }
            if (!same(reader.attributes())) throw FileError(I18n::text("The server file changed. Reopen it before saving; your changes remain open."));
        };
        verify(); QByteArray bytes;
        if (progress) progress(path, 0, before.size);
        std::optional<QStringDecoder> decoder;
        const auto marked = qsizetype(qMin<quint64>(4, before.size));
        if (!marked) decoder.emplace(QStringDecoder::Utf8);
        QByteArray start;
        readPipelined(h, before.size, path, deadline, [&](const QByteArray &received) {
            QByteArray chunk = received;
            if (validateText) {
                if (!decoder) {
                    start += received;
                    if (start.size() < marked) return;
                    switch (EditorText::encodingOf(start)) {
                    case EditorText::Encoding::Utf16LE: decoder.emplace(QStringDecoder::Utf16LE); break;
                    case EditorText::Encoding::Utf16BE: decoder.emplace(QStringDecoder::Utf16BE); break;
                    case EditorText::Encoding::Utf32LE: decoder.emplace(QStringDecoder::Utf32LE); break;
                    case EditorText::Encoding::Utf32BE: decoder.emplace(QStringDecoder::Utf32BE); break;
                    case EditorText::Encoding::Utf8: decoder.emplace(QStringDecoder::Utf8); break;
                    }
                    chunk = start; start.clear();
                }
                const QString decoded = (*decoder)(chunk);
                if (decoder->hasError()) throw FileTextError(I18n::text("Editor opens only regular UTF-8 text files."));
                for (const auto c : decoded) if ((c.unicode() < 32 && c != '\n' && c != '\r' && c != '\t') || c.unicode() == 127)
                    throw FileTextError(I18n::text("Editor opens only regular UTF-8 text files."));
            }
            bytes += chunk;
            if (progress) progress(path, quint64(bytes.size()), before.size);
        }, I18n::text("The server file changed. Reopen it before saving; your changes remain open."));
        verify(); closeHandle(h, deadline); opened = false;
        RemoteEntry after;
        if (quint64(bytes.size()) != before.size || !stat(path, after, deadline) || !same(after))
            throw FileError(I18n::text("The server file changed. Reopen it before saving; your changes remain open."));
        if (snapshot) *snapshot = after;
        return bytes;
    } catch (...) {
        if (opened && !m_cancel.load() && alive() && m_protocolUsable) {
            try { closeHandle(h, deadline); } catch (...) { m_protocolUsable = false; }
        }
        throw;
    }
} catch (const std::bad_alloc &) {
    throw FileError(I18n::text("File is unreadable or too large."));
}
void SftpClient::createEditorFile(const QString &path) {
    if (!path.startsWith('/') || !safeName(path.section('/', -1))) throw FileError(I18n::text("Enter a filename without a path."));
    requireNewTarget(path, false);
    QByteArray value;
    try { value = handle(3, pathBytes(path) + u32(2 | 8 | 32) + u32(4) + u32(0666)); }
    catch (const FileError &failure) { checkCreationFailure(path, false, failure); throw; }
    closeHandle(value);
}
QString SftpClient::saveSmallFile(const QString &path, const QString &originalDigest, const QByteArray &text, const Progress &progress, RemoteEntry *saved) try {
    const auto digest = [](const QByteArray &bytes) { return QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha3_256).toHex()); };
    RemoteEntry before;
    QByteArray body;
    bool validText = EditorText::utf8Body(text, &body);
    const auto decoded = QString::fromUtf8(body);
    validText = validText && decoded.toUtf8() == body;
    for (const auto c : decoded) if ((c.unicode() < 32 && c != '\n' && c != '\r' && c != '\t') || c.unicode() == 127) validText = false;
    if (!validText || originalDigest.size() != 64 || !stat(path, before) || !before.regular())
        throw FileError(I18n::text("Editor opens only regular UTF-8 text files."));
    if (!m_posixRename) throw FileError("Server cannot safely replace files (posix-rename unavailable): " + path);
    if (digest(readEditorFile(path)) != originalDigest) throw FileError(I18n::text("The server file changed. Reopen it before saving; your changes remain open."));
    checkUploadSpace(path,quint64(text.size()));
    const auto temporary = temporaryName(path, ".nito-code-", QUuid::createUuid().toString(QUuid::WithoutBraces));
    bool created = false, committing = false; QByteArray handleValue;
    const auto failure = [&](const QString &message) {
        if (created && !m_cancel.load() && alive() && m_protocolUsable) {
            if (!handleValue.isEmpty()) { try { closeHandle(handleValue); } catch (...) {} }
            try { status(request(13, pathBytes(temporary)), temporary); created = false; } catch (...) {}
        }
        return FileError(message + (committing ? '\n' + I18n::text("The save could not be confirmed. Your changes are still open.") : QString())
            + (created ? "\nIncomplete upload may remain at: " + temporary : QString()));
    };
    try {
        handleValue = handle(3, pathBytes(temporary) + u32(2 | 8 | 32) + u32(4) + u32(0600)); created = true;
        for (qsizetype offset = 0; offset < text.size();) {
            check(); const auto chunk = text.mid(offset, 32768);
            status(request(6, str(handleValue) + u64(offset) + str(chunk)), temporary);
            if (progress) progress(path, offset + chunk.size(), text.size());
            offset += chunk.size();
        }
        QByteArray attributes = u32(before.hasOwner ? 2 | 4 : 4);
        if (before.hasOwner) attributes += u32(before.uid) + u32(before.gid);
        attributes += u32(before.mode & 07777);
        try { status(request(10, str(handleValue) + attributes), temporary); }
        catch (const FileError &error) {
            if (error.statusCode != 0) {
                const auto message = I18n::text("Could not preserve the server file's owner, group or permissions. Your changes remain open.", "Editor save refusal when the SFTP server rejects restoring ownership, group or mode on the temporary replacement. The original file is not replaced; do not bypass this failure by discarding its metadata or by writing in place.");
                throw FileError(message + "\n" + path, error.statusCode);
            }
            throw;
        }
        closeHandle(handleValue); handleValue.clear();
        RemoteEntry latest;
        if (digest(readEditorFile(path)) != originalDigest || !stat(path, latest) || !latest.regular()
            || latest.mode != before.mode || latest.hasOwner != before.hasOwner
            || (before.hasOwner && (latest.uid != before.uid || latest.gid != before.gid)))
            throw FileError(I18n::text("The server file changed. Reopen it before saving; your changes remain open."));
        check(); committing = true;
        status(request(200, str("posix-rename@openssh.com") + pathBytes(temporary) + pathBytes(path)), path); created = false;
        if (digest(readEditorFile(path, QDeadlineTimer::Forever, 8 * 1024 * 1024, saved)) != digest(text)) throw FileError(I18n::text("The save could not be confirmed. Your changes are still open."));
        return digest(text);
    } catch (const FileError &error) {
        throw failure(error.message);
    } catch (const std::bad_alloc &) {
        throw failure(I18n::text("File is unreadable or too large."));
    }
} catch (const std::bad_alloc &) {
    throw FileError(I18n::text("File is unreadable or too large."));
}
void SftpClient::mkdir(const QString &path, quint32 mode) { status(request(14,pathBytes(path) + u32(4) + u32(mode & 0777)),path); }
void SftpClient::readPipelined(const QByteArray &handleValue,quint64 size,const QString &path,QDeadlineTimer deadline,
                               const std::function<void(const QByteArray &)> &deliver,const QString &changed) {
    if (m_duplicateCleanup && (deadline.isForever() || deadline.remainingTime()>m_cleanupDeadline.remainingTime())) deadline=m_cleanupDeadline;
    if (!m_protocolUsable) throw FileError("SSH connection cannot be reused.");
    struct Read {quint64 offset=0;quint32 size=0;bool last=false;};
    QHash<quint32,Read> pending;
    QMap<quint64,QByteArray> early;
    quint64 issued=0,delivered=0;
    bool finalIssued=false,finalSeen=false;
    std::exception_ptr failure;
    SftpTransferWindow window(m_requests,m_block,MaximumBufferedOutput);
    const auto issue=[&](quint64 offset,quint32 count,bool last) {
        const auto id=nextId();pending.insert(id,{offset,count,last});
        send(QByteArray(1,char(5))+u32(id)+str(handleValue)+u64(offset)+u32(count+(last?1U:0U)),true);
    };
    for (;;) {
        const auto limit=window.requests();
        const auto budget=quint64(limit)*m_block;
        while(!failure && !finalIssued && pending.size()<requestRoom(limit) && issued-delivered<budget) {
            const auto count=quint32(qMin(qMin(quint64(m_block),budget-(issued-delivered)),size-issued));
            finalIssued=issued+count==size;issue(issued,count,finalIssued);issued+=count;
        }
        if(pending.isEmpty()) break;
        auto packet=receive(60000,deadline);Reader envelope{packet};const auto type=envelope.byte();const auto id=envelope.number();
        if(!pending.contains(id)) throw FileError("Unexpected SFTP response identifier.");
        const auto part=pending.take(id);packet.remove(1,4);
        if(pending.isEmpty()) m_protocolUsable=true;
        if(failure) continue;
        try {
            if(type!=103) {
                if(code(packet)!=1) {status(packet,path);throw FileError("Invalid SFTP data reply.");}
                if(part.size) throw FileError(changed);
                finalSeen=true;continue;
            }
            Reader reply{packet};reply.byte();
            auto bytes=reply.string();
            if(bytes.isEmpty() || reply.at!=packet.size()) throw FileError("Invalid SFTP data reply.");
            if(quint32(bytes.size())>part.size) throw FileError(part.last ? changed : QStringLiteral("Invalid SFTP data reply."));
            if(quint32(bytes.size())<part.size) issue(part.offset+quint64(bytes.size()),part.size-quint32(bytes.size()),part.last);
            else if(part.last) finalSeen=true;
            early.insert(part.offset,std::move(bytes));
            for(auto next=early.find(delivered);next!=early.end();next=early.find(delivered)) {
                const QByteArray chunk=next.value();early.erase(next);
                delivered+=quint64(chunk.size());deliver(chunk);
                window.confirmed(quint64(chunk.size()),size-qMin(size,delivered));
            }
        } catch(...) {failure=std::current_exception();early.clear();}
    }
    if(failure) std::rethrow_exception(failure);
    if(delivered!=size || !finalSeen) throw FileError(changed);
    m_protocolUsable=true;
}
QString SftpClient::checksum(const QString &path) {
    RemoteEntry before;
    if (!stat(path, before) || !before.regular() || before.size >= quint64(FileChecksum::Limit))
        throw FileError(I18n::text("Checksums are available only for regular files smaller than 1 MiB."));
    const auto h = handle(3, pathBytes(path) + u32(1) + u32(0));
    try {
        const auto verify = [&] {
            const auto packet = request(8, str(h)); Reader reader{packet};
            if (reader.byte() != 105) { status(packet, path); throw FileError("Invalid file attributes reply."); }
            const auto current = reader.attributes();
            if (!current.regular() || current.size != before.size || current.modified != before.modified)
                throw FileError(I18n::text("File changed while calculating its checksum."));
        };
        verify();
        QCryptographicHash hash(QCryptographicHash::Sha3_256);
        readPipelined(h, before.size, path, QDeadlineTimer::Forever, [&hash](const QByteArray &bytes) { hash.addData(bytes); },
                      I18n::text("File changed while calculating its checksum."));
        verify(); closeHandle(h);
        return QString::fromLatin1(hash.result().toHex());
    } catch (...) { if (!m_cancel.load() && alive()) { try { closeHandle(h); } catch (...) {} } throw; }
}
void SftpClient::upload(const QString &local, const QString &remote, const Progress &progress, const Overwrite &overwrite, int depth) {
#ifndef Q_OS_WIN
    LocalDirectory parent(QFileInfo(local).absolutePath());
    uploadAt(local,remote,parent.descriptor,progress,overwrite,depth);
}
void SftpClient::uploadAt(const QString &local, const QString &remote, int parent, const Progress &progress, const Overwrite &overwrite, int depth) {
    if(pendingUpload(remote)) m_resumeOptions->recovery=true;
    check(); if (depth > 64) throw FileError("Maximum folder nesting exceeded.");
    struct stat source{};
    if (!localDetails(parent,QFileInfo(local).fileName(),local,source)) throw FileError(localError(local));
    if (!S_ISDIR(source.st_mode) && !S_ISREG(source.st_mode))
        throw FileError("Symbolic links and special files are not transferred: " + local);
    std::unique_ptr<LocalDirectory> directory;
    if (S_ISDIR(source.st_mode)) directory=std::make_unique<LocalDirectory>(parent,QFileInfo(local).fileName(),local,true);
    RemoteEntry target; const bool exists=stat(remote,target);
    if (exists && !(directory?target.directory():target.regular())) throw FileError("Destination has a different file type: " + remote);
    if (directory) {
        if (::fstat(directory->descriptor,&source)!=0) throw FileError(localError(local));
        if (!exists) { mkdir(remote,0700|(source.st_mode&0077)); noteNewUpload(remote,true); }
        for (const auto &name:localEntries(directory->descriptor,local))
            uploadAt(QDir(local).filePath(name),join(remote,name),directory->descriptor,progress,overwrite,depth+1);
    } else {
        if (exists && !overwrite(remote)) return;
        uploadFile(local,remote,progress,exists,exists?target.mode:0666,parent,exists?&target:nullptr);
    }
#else
    check(); if (depth > 64) throw FileError("Maximum folder nesting exceeded.");
    auto localGuard=WinPlatform::open(local,FILE_READ_ATTRIBUTES);
    QFileInfo file(local); rejectLinkOrSpecial(file);
    RemoteEntry target; const bool exists = stat(remote,target);
    if (exists && !(file.isDir() ? target.directory() : target.regular())) throw FileError("Destination has a different file type: " + remote);
    if (file.isDir()) {
        if (!exists) { mkdir(remote, localDirectoryMode(local)); noteNewUpload(remote,true); }
        QDir dir(local); if (!dir.isReadable()) throw FileError("Could not read folder: " + local);
        for (const auto &child : dir.entryInfoList(QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden | QDir::System, QDir::Name))
            upload(child.filePath(),join(remote,child.fileName()),progress,overwrite,depth+1);
    } else {
        if (exists && !overwrite(remote)) return;
        uploadFile(local,remote,progress,exists,exists ? target.mode : 0666,-1,exists ? &target : nullptr);
    }
#endif
}
void SftpClient::uploadFile(const QString &local, const QString &remote, const Progress &progress, bool replace, quint32 permissions, int parent, const RemoteEntry *approved) {
    if(m_resumeOptions && m_resumeOptions->records.contains(UploadResume::key(m_resumeOptions->scope,remote))) m_resumeOptions->recovery=true;
    if (replace && !m_posixRename) throw FileError("Server cannot safely replace files (posix-rename unavailable): " + remote);
    QFile input;
#ifdef Q_OS_WIN
    if (!replace) permissions &= 0644;
    Q_UNUSED(parent);
    const int fd = NativeFile::openRead(local);
#else
    const int fd = ::openat(parent,localName(QFileInfo(local).fileName()).constData(),O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_NOFOLLOW);
#endif
    NativeFile::Stat info{};
    if (fd < 0) throw FileError(localError(local));
    if (NativeFile::stat(fd,&info) || !NativeFile::regular(info.st_mode) || info.st_size < 0) { NativeFile::close(fd); throw FileError("Not a regular file: " + local); }
    attachFile(input,fd,QIODevice::ReadOnly);
    if(m_resumeOptions && !m_resumeOptions->scope.isEmpty()
        && ((quint64(info.st_size)>UploadResume::MinimumBytes && resumableName(remote)) || m_resumeOptions->records.contains(UploadResume::key(m_resumeOptions->scope,remote)))) {
        uploadResumable(input,local,remote,progress,replace,permissions,info,approved);return;
    }
    checkUploadSpace(remote,quint64(info.st_size));
    RemoteEntry beforeTarget; const bool targetExists=stat(remote,beforeTarget);
    if (targetExists!=replace || (targetExists && !beforeTarget.regular()) || (targetExists && approved && !beforeTarget.sameVersion(*approved)))
        throw FileError("Destination changed during transfer: " + remote);
    const QString temporary = temporaryName(remote, ".nito-part-", QUuid::createUuid().toString(QUuid::WithoutBraces));
    bool created = false;
    QByteArray h;
    try {
        m_uploadCandidates.insert(temporary);
        h = handle(3,pathBytes(temporary) + u32(2|8|32) + u32(4) + u32(0600)); created = true;
        quint64 offset = 0, issued = 0; progress(local,0,info.st_size);
        QHash<quint32,quint64> pending;
        bool eof = false;
        SftpTransferWindow window(m_requests,m_block,MaximumBufferedOutput);
        while (!eof || !pending.isEmpty()) {
            while (!eof && pending.size()<requestRoom(window.requests())) {
                check(); const auto data=uploadBlock(input,quint64(info.st_size)-issued,local);
                if (data.isEmpty()) {eof=true; break;}
                const auto id=nextId();
                if (pending.contains(id)) throw FileError("Duplicate SFTP request identifier.");
                m_protocolUsable=false; pending.insert(id,data.size());
                send(uploadPacket(id,h,issued,data));
                issued+=data.size();
            }
            if (pending.isEmpty()) break;
            auto packet=receive(); Reader reply{packet}; reply.byte(); const auto id=reply.number();
            if (!pending.contains(id)) throw FileError("Unexpected SFTP response identifier.");
            const auto size=pending.take(id);
            packet.remove(1,4); writeStatus(packet,temporary);
            if (pending.isEmpty()) m_protocolUsable=true;
            offset+=size; progress(local,offset,info.st_size);
            window.confirmed(size,quint64(info.st_size)-offset);
        }
        if (offset != quint64(info.st_size) || !unchanged(fd, info)) throw FileError("Source file changed during upload: " + local);
        check();
        { RemoteEntry latestTarget;
          if (stat(remote,latestTarget)!=targetExists || (targetExists && !latestTarget.sameVersion(beforeTarget))) throw FileError("Destination changed during transfer: " + remote); }
        try { status(request(10,str(h)+replacementAttributes(replace,beforeTarget,replace ? replacementMode(info.st_mode, permissions) : info.st_mode & permissions & 0666)),temporary); }
        catch (const FileError &error) { if (error.statusCode != 0 && replace && beforeTarget.hasOwner) throw FileError(ownerRefused(remote), error.statusCode); throw; }
        closeHandle(h); h.clear();
        if (replace) status(request(200,str("posix-rename@openssh.com") + pathBytes(temporary) + pathBytes(remote)),remote);
        else { status(request(18,pathBytes(temporary)+pathBytes(remote)),remote); noteNewUpload(remote,false); }
        uploadFinished(temporary);
    } catch (const FileError &e) {
        if(m_cancel.load()) {cleanupUploads();created=m_createdUploads.contains(temporary);if(m_resumeOptions) throw FileError(canceledText());}
        if (created && !m_cancel.load() && alive() && m_protocolUsable) {
            if (!h.isEmpty()) {try {closeHandle(h);} catch (...) {}}
            try { status(request(13,pathBytes(temporary)),temporary); created = false; uploadFinished(temporary); } catch (...) {}
        }
        if (!m_protocolUsable) {signalSshProcessGroup(m_process); m_process.kill(); m_process.waitForFinished(1000);}
        throw FileError(e.message + (created ? "\nIncomplete upload may remain at: " + temporary : QString()));
    }
}
void SftpClient::download(const QString &remote, const QString &local, const Progress &progress, const Overwrite &overwrite, int depth) {
#ifdef Q_OS_WIN
    if(!WinPlatform::safeName(remote.section('/',-1)))throw FileError("This filename cannot be stored on Windows: "+remote);
    check(); if (depth > 64) throw FileError("Maximum folder nesting exceeded.");
    RemoteEntry entry; if (!stat(remote,entry)) throw FileError("Remote file no longer exists: " + remote);
    if (!entry.regular() && !entry.directory()) throw FileError("Symbolic links and special files are not transferred: " + remote);
    WinPlatform::Parents localGuard(local);
    if(QFileInfo::exists(local)){auto item=WinPlatform::open(local,FILE_READ_ATTRIBUTES);}
    QFileInfo target(local);
    if (target.isSymLink() || (target.exists() && (entry.directory() ? !target.isDir() : !target.isFile()))) throw FileError("Unsafe destination or different file type: " + local);
    if (entry.directory()) {
        if (!target.exists()) {
            if (!QDir().mkdir(local)) throw FileError("Could not create local folder: " + local);
            localDirectoryMode(local, 0700 | (entry.mode & 0077));
        }
        for (const auto &child : list(remote)) download(join(remote,child.name),QDir(local).filePath(child.name),progress,overwrite,depth+1);
    } else {
        const auto approved = target.exists() ? std::optional(WinPlatform::info(WinPlatform::open(local,FILE_READ_ATTRIBUTES).value)) : std::nullopt;
        if (approved && !overwrite(local)) return;
        WinPlatform::DownloadFile output(local, approved);
        downloadFile(remote,entry,progress,output.stream);
        check(); output.commit();
    }
#else
    LocalDirectory parent(QFileInfo(local).absolutePath());
    downloadAt(remote,local,parent.descriptor,progress,overwrite,depth);
#endif
}
#ifndef Q_OS_WIN
void SftpClient::downloadAt(const QString &remote, const QString &local, int parent, const Progress &progress,
                            const Overwrite &overwrite, int depth) {
    check(); if (depth > 64) throw FileError("Maximum folder nesting exceeded.");
    const auto name=QFileInfo(local).fileName();
    if (!safeName(name)) throw FileError("Unsafe destination or different file type: " + local);
    RemoteEntry entry; if (!stat(remote,entry)) throw FileError("Remote file no longer exists: " + remote);
    if (!entry.regular() && !entry.directory()) throw FileError("Symbolic links and special files are not transferred: " + remote);
    struct stat target{}; const bool exists=localDetails(parent,name,local,target);
    if (exists && (entry.directory() ? !S_ISDIR(target.st_mode) : !S_ISREG(target.st_mode)))
        throw FileError("Unsafe destination or different file type: " + local);
    if (entry.directory()) {
        auto directory=downloadDirectory(parent,name,local,entry.mode,exists);
        for (const auto &child:list(remote))
            downloadAt(join(remote,child.name),QDir(local).filePath(child.name),directory->descriptor,progress,overwrite,depth+1);
    } else {
        if (exists && !overwrite(local)) return;
        LocalDownload output(parent,local,entry.mode,exists ? std::optional(target) : std::nullopt);
        downloadFile(remote,entry,progress,output.stream);
        check(); output.commit();
    }
}
#endif
void SftpClient::downloadFile(const QString &remote, const RemoteEntry &entry, const Progress &progress, QIODevice &output) {
    const auto h = handle(3,pathBytes(remote)+u32(1)+u32(0)); quint64 offset = 0;
    const QString changed = "Remote file changed during download: " + remote;
    const auto verify = [&] {
        const auto packet = request(8, str(h)); Reader r{packet};
        if (r.byte() != 105) { status(packet, remote); throw FileError("Invalid file attributes reply."); }
        const auto current = r.attributes();
        if (!current.regular() || current.size != entry.size || current.modified != entry.modified)
            throw FileError("Remote file changed during download: " + remote);
    };
    try {
        verify();
        progress(remote,0,entry.size);
        readPipelined(h,entry.size,remote,QDeadlineTimer::Forever,[&](const QByteArray &data) {
            if (output.write(data) != data.size()) throw FileError(output.errorString());
            offset += quint64(data.size()); progress(remote,offset,entry.size);
        },changed);
        if (offset != entry.size) throw FileError(changed);
        verify(); closeHandle(h);
    } catch (...) {
        if (!m_cancel.load() && alive() && m_protocolUsable) {
            try { closeHandle(h); }
            catch (...) { m_protocolUsable = false; }
        }
        throw;
    }
}

void SftpClient::transferFiles(bool upload, const QStringList &sources, const QString &destination, int parallel,
                               const Progress &progress, const Overwrite &overwrite,UploadResume::Options *resume,const PlanObserver &planned) {
    const BackupActivity::Busy busy;
    if (!m_protocolUsable) throw FileError("SSH connection cannot be reused.");
    m_uploadCleanupAttempted=false;
    if (upload && idle()) {
        m_uploadCandidates.clear();
        m_createdUploads.clear();
        m_uploadDirectoryCandidates.clear();
        m_uploadDirectories.clear();
        m_removedUploads.clear();
    }
    const QScopedValueRollback options(m_resumeOptions,upload?resume:nullptr);
    const auto cleanup=qScopeGuard([&] {if(upload && m_cancel.load()) {try {cleanupUploads();} catch(...) {}}});
    if (upload) { m_newUploads.clear(); m_collectNewUploads = true; }
    const auto folderRights=qScopeGuard([&] {
        if (!upload) return;
        m_collectNewUploads = false;
        if (!m_cancel.load() && alive() && m_protocolUsable) { try { inheritFolderRights(); } catch (...) {} }
        m_newUploads.clear();
    });
    if (parallel < 1 || parallel > 20) throw FileError("Invalid parallel transfer count.");
    if (sources.isEmpty()) return;
    if(m_resumeOptions && !m_resumeOptions->directory.isEmpty()) {
        prepareUploadResume(*m_resumeOptions);
    }
#ifdef Q_OS_WIN
    std::unique_ptr<WinPlatform::Parents> destinationParents;
    if (!upload) destinationParents=std::make_unique<WinPlatform::Parents>(QDir(destination).filePath("nito-transfer"));
#else
    std::unique_ptr<LocalDirectory> destinationDirectory;
    if (!upload) destinationDirectory=std::make_unique<LocalDirectory>(destination);
    QHash<QString,QStringList> sourceParents;
    std::unique_ptr<LocalDirectory> sourceDirectory;
    if (upload) sourceDirectory=uploadRoot(sources,sourceParents);
    const auto parentNames=[&](const QString &target) {
        auto names=QDir(QFileInfo(destination).absoluteFilePath()).relativeFilePath(QFileInfo(target).absoluteFilePath()).split('/',Qt::SkipEmptyParts);
        if (names.isEmpty()) throw FileError("Unsafe destination or different file type: " + target);
        for (const auto &name:names) if (!safeName(name)) throw FileError("Unsafe destination or different file type: " + target);
        names.removeLast(); return names;
    };
#endif
    if (parallel == 1) {
        for (const auto &source : sources) {
            const auto target = join(destination, upload?QFileInfo(source).fileName():source.section('/',-1));
            if (upload) {
#ifdef Q_OS_WIN
                this->upload(source,target,progress,overwrite);
#else
                auto parent=localParents(sourceDirectory->descriptor,sourceParents.value(source),source);
                uploadAt(source,target,parent->descriptor,progress,overwrite,0);
#endif
            }
            else {
#ifdef Q_OS_WIN
                download(source,target,progress,overwrite);
#else
                downloadAt(source,target,destinationDirectory->descriptor,progress,overwrite,0);
#endif
            }
        }
        return;
    }
    struct Planned { QString source, target; RemoteEntry entry; bool replace = false; QStringList sourceParents; std::optional<NativeFile::Stat> approved{}; quint64 bytes = 0; };
    QVector<Planned> files; QSet<QString> targets;
    std::function<void(const QString &, const QString &, int, int, const QStringList &, const FileStatus &)> plan;
    const auto planUploads=[&](const QStringList &sources,const QString &destination,int depth,int parent,const QStringList &parents) {
        for (qsizetype first=0;first<sources.size();first+=64) {
            const auto count=qMin<qsizetype>(64,sources.size()-first);
            QStringList paths;
            for (qsizetype i=0;i<count;++i) paths.append(join(destination,QFileInfo(sources[first+i]).fileName()));
            const auto states=statMany(paths);
            for (qsizetype i=0;i<count;++i) {
                const auto &source=sources[first+i];
#ifndef Q_OS_WIN
                if (depth==0) {
                    const auto names=sourceParents.value(source);
                    auto directory=localParents(sourceDirectory->descriptor,names,source);
                    plan(source,paths[i],depth,directory->descriptor,names,states[i]);
                    continue;
                }
#endif
                plan(source,paths[i],depth,parent,parents,states[i]);
            }
        }
    };
    plan = [&](const QString &source, const QString &target, int depth, int parent, const QStringList &parents, const FileStatus &state) {
        if(upload && m_resumeOptions && m_resumeOptions->records.contains(UploadResume::key(m_resumeOptions->scope,target))) m_resumeOptions->recovery=true;
        check(); if (depth > 64) throw FileError("Maximum folder nesting exceeded.");
#ifdef Q_OS_WIN
        Q_UNUSED(parent);
        Q_UNUSED(parents);
        if(!upload&&!WinPlatform::safeName(source.section('/',-1)))throw FileError("This filename cannot be stored on Windows: "+source);
        const auto targetKey=upload?target:QDir::cleanPath(QFileInfo(target).absoluteFilePath()).toCaseFolded();
#else
        const auto targetKey=target;
#endif
        if (targets.contains(targetKey)) throw FileError("Multiple items have the same destination: " + target);
        if (targets.size() >= 200000) throw FileError("Too many items in one transfer (limit 200000).");
        targets.insert(targetKey);
        if (upload) {
#ifdef Q_OS_WIN
            const QFileInfo local(source); rejectLinkOrSpecial(local);
            const bool directory=local.isDir();
#else
            struct stat local{};
            if (!localDetails(parent,QFileInfo(source).fileName(),source,local)) throw FileError(localError(source));
            if (!S_ISDIR(local.st_mode) && !S_ISREG(local.st_mode))
                throw FileError("Symbolic links and special files are not transferred: " + source);
            const bool directory=S_ISDIR(local.st_mode);
#endif
            const auto &remote=state.entry; const bool exists=state.exists;
            if (exists && !(directory ? remote.directory() : remote.regular()))
                throw FileError("Destination has a different file type: " + target);
            if (directory) {
#ifdef Q_OS_WIN
                QDir folder(source); if (!folder.isReadable()) throw FileError("Could not read folder: " + source);
                if (!exists) { mkdir(target, localDirectoryMode(source)); noteNewUpload(target,true); }
                QStringList children;
                for (const auto &child:folder.entryInfoList(QDir::AllEntries|QDir::NoDotAndDotDot|QDir::Hidden|QDir::System,QDir::Name))
                    children.append(child.filePath());
                planUploads(children,target,depth+1,-1,{});
#else
                LocalDirectory folder(parent,QFileInfo(source).fileName(),source,true);
                if (::fstat(folder.descriptor,&local)!=0) throw FileError(localError(source));
                if (!exists) { mkdir(target,0700|(local.st_mode&0077)); noteNewUpload(target,true); }
                auto names=parents; names.append(QFileInfo(source).fileName());
                QStringList children;
                for (const auto &name:localEntries(folder.descriptor,source)) children.append(QDir(source).filePath(name));
                planUploads(children,target,depth+1,folder.descriptor,names);
#endif
            } else if (!exists || overwrite(target)) {
                if (exists && !m_posixRename) throw FileError("Server cannot safely replace files (posix-rename unavailable): " + target);
                files.append({source,target,remote,exists,parents});
#ifdef Q_OS_WIN
                files.last().bytes = quint64(local.size());
#else
                files.last().bytes = quint64(local.st_size);
#endif
            }
        } else {
#ifdef Q_OS_WIN
            WinPlatform::Parents parents(target);
#else
            auto parents=localParents(destinationDirectory->descriptor,parentNames(target),target);
#endif
            RemoteEntry remote;
            const bool listed = state.exists && state.entry.regular() && state.entry.hasSize && state.entry.hasModified;
            if (listed) remote = state.entry;
            if ((!listed && !stat(source, remote)) || (!remote.regular() && !remote.directory()))
                throw FileError("Missing or unsupported remote file: " + source);
#ifdef Q_OS_WIN
            const QFileInfo local(target);
            if (local.isSymLink() || (local.exists() && (remote.directory() ? !local.isDir() : !local.isFile())))
                throw FileError("Unsafe destination or different file type: " + target);
            if (remote.directory()) {
                if (!local.exists()) {
                    if (!QDir().mkdir(target)) throw FileError("Could not create local folder: " + target);
                    localDirectoryMode(target, 0700 | (remote.mode & 0077));
                }
                for (const auto &child:list(source)) plan(join(source,child.name),join(target,child.name),depth+1,-1,{},{true,child});
            } else {
                if (planned) planned(source,target,remote.size);
                const auto approved = local.exists() ? std::optional(WinPlatform::info(WinPlatform::open(target,FILE_READ_ATTRIBUTES).value)) : std::nullopt;
                if (!approved || overwrite(target)) files.append({source,target,remote,approved.has_value(),{},approved});
            }
#else
            struct stat local{}; const bool exists=localDetails(parents->descriptor,QFileInfo(target).fileName(),target,local);
            if (exists && (remote.directory()?!S_ISDIR(local.st_mode):!S_ISREG(local.st_mode)))
                throw FileError("Unsafe destination or different file type: " + target);
            if (remote.directory()) {
                auto directory=downloadDirectory(parents->descriptor,QFileInfo(target).fileName(),target,remote.mode,exists);
                for (const auto &child:list(source)) plan(join(source,child.name),join(target,child.name),depth+1,-1,{},{true,child});
            } else {
                if (planned) planned(source,target,remote.size);
                if (!exists || overwrite(target)) files.append({source,target,remote,exists,{},exists ? std::optional(local) : std::nullopt});
            }
#endif
        }
    };
    if (upload) planUploads(sources,destination,0,-1,{});
    else for (const auto &source:sources) plan(source,join(destination,QFileInfo(source).fileName()),0,-1,{},{});
    check();
    if (planned) planned({},{},0);
    if(upload && m_resumeOptions && !m_resumeOptions->scope.isEmpty() && !m_resumeOptions->records.isEmpty()) {
        QVector<Planned> fresh;fresh.reserve(files.size());
        for(const auto &file:files) {
            if(!m_resumeOptions->records.contains(UploadResume::key(m_resumeOptions->scope,file.target))) {fresh.append(file);continue;}
#ifdef Q_OS_WIN
            uploadFile(file.source,file.target,progress,file.replace,file.replace?file.entry.mode:0666,-1,file.replace?&file.entry:nullptr);
#else
            auto parent=localParents(sourceDirectory->descriptor,file.sourceParents,file.source);
            uploadFile(file.source,file.target,progress,file.replace,file.replace?file.entry.mode:0666,parent->descriptor,file.replace?&file.entry:nullptr);
#endif
        }
        files=std::move(fresh);
    }
    if (!upload && files.size() == 1 && files.first().entry.size > m_block) {
        const auto &file = files.first();
#ifdef Q_OS_WIN
        WinPlatform::Parents parents(file.target);
        const QFileInfo local(file.target);
        if (local.isSymLink() || (local.exists() && (!local.isFile() || !file.replace)))
            throw FileError("Destination changed during transfer: " + file.target);
        WinPlatform::DownloadFile output(file.target,file.approved);
#else
        auto parents=localParents(destinationDirectory->descriptor,parentNames(file.target),file.target);
        LocalDownload output(parents->descriptor,file.target,file.entry.mode,file.approved);
#endif
        downloadFile(file.source,file.entry,progress,output.stream);
        check(); output.commit();
        return;
    }
    enum Stage { Space, UploadDirectory, Opening, UploadOpened, UploadFolder, UploadNamed, UploadChecked, UploadFinalFolder,
                 UploadFinalNamed, UploadRemoved, Validating, Reading, Writing, Verifying, Permissions, Closing, Renaming, Finished, TargetChecked };
    struct Active {
#ifdef Q_OS_WIN
        std::unique_ptr<WinPlatform::Parents> localParents;
#endif
        Planned file;
        std::unique_ptr<QFile> input;
#ifdef Q_OS_WIN
        std::unique_ptr<WinPlatform::DownloadFile> output;
#else
        std::unique_ptr<LocalDownload> output;
#endif
        QByteArray handle;
        QString temporary;
        QString directory;
        quint64 offset = 0, size = 0, issued = 0;
        int writes = 0, reads = 0;
        bool eof = false, probe = false;
        QMap<quint64, QByteArray> early;
        NativeFile::Stat source{};
        std::unique_ptr<UploadResume::Ticket> ticket;
        QByteArray digest;
        RemoteEntry uploaded;
        QDeadlineTimer spaceDeadline;
        Stage stage = Opening;
    };
    std::vector<std::unique_ptr<Active>> active;
    struct Pending { Active *file=nullptr; quint64 bytes=0, offset=0; quint8 type=0; };
    bool recoverable=true;
    QHash<quint32, Pending> pending;
    qsizetype next = 0;
    const int concurrentFiles=qMax(1,qMin(parallel,int(files.size())));
    SftpTransferWindow window(m_requests,m_block,MaximumBufferedOutput);
    quint64 batchRemaining = 0;
    for (const auto &file : files) batchRemaining += upload ? file.bytes : file.entry.size;
    const auto confirmedBytes = [&](quint64 bytes) { batchRemaining -= qMin(bytes,batchRemaining); window.confirmed(bytes,batchRemaining); };
    const auto issue = [&](Active &file, Stage stage, quint8 type, const QByteArray &body, quint64 bytes=0, quint64 offset=0) {
        check(); const auto id = nextId();
        if (pending.contains(id)) throw FileError("Duplicate SFTP request identifier.");
        recoverable=false;
        file.stage = stage; pending.insert(id, {&file,bytes,offset,type}); m_protocolUsable=false;
        send(QByteArray(1, char(type)) + u32(id) + body);
        recoverable=true;
    };
    const auto openUpload=[&](Active &file) {
        const auto token=QUuid::createUuid().toString(QUuid::WithoutBraces);
        if(file.ticket) {
            file.directory=file.file.target+".nito-part-"+token;
            file.temporary=join(file.directory,"file-"+QUuid::createUuid().toString(QUuid::WithoutBraces));
            m_uploadDirectoryCandidates.insert(file.directory);
            issue(file,UploadDirectory,14,pathBytes(file.directory)+u32(4)+u32(0700));
        } else {
            file.temporary=temporaryName(file.file.target,".nito-part-",token);m_uploadCandidates.insert(file.temporary);
            issue(file,Opening,3,pathBytes(file.temporary)+u32(2|8|32)+u32(4)+u32(0600));
        }
    };
    const auto begin = [&](Active &file) {
        check(); file.file = files[next++];
#ifdef Q_OS_WIN
        file.localParents=std::make_unique<WinPlatform::Parents>(upload?file.file.source:file.file.target);
#endif
        if (upload) {
            file.input = std::make_unique<QFile>();
#ifdef Q_OS_WIN
            const int fd = NativeFile::openRead(file.file.source);
#else
            auto parent=localParents(sourceDirectory->descriptor,file.file.sourceParents,file.file.source);
            const int fd=::openat(parent->descriptor,localName(QFileInfo(file.file.source).fileName()).constData(),O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_NOFOLLOW);
#endif
            if (fd < 0) throw FileError(localError(file.file.source));
            NativeFile::Stat info{};
            if (NativeFile::stat(fd, &info) || !NativeFile::regular(info.st_mode) || info.st_size < 0) {
                NativeFile::close(fd); throw FileError("Not a regular file: " + file.file.source);
            }
            attachFile(*file.input,fd,QIODevice::ReadOnly);
            file.size = info.st_size;
            file.source = info;
            if(m_resumeOptions && !m_resumeOptions->scope.isEmpty() && file.size>UploadResume::MinimumBytes && resumableName(file.file.target)) {
                file.ticket=std::make_unique<UploadResume::Ticket>(m_resumeOptions->directory,m_resumeOptions->scope,file.file.target,m_cancel);
                if(file.ticket->present) {m_resumeOptions->recovery=true;throw FileError(I18n::text("Upload state changed. Start the upload again."));}
                file.digest=uploadDigest(*file.input,file.size,file.file.source);
                if(!unchanged(fd,info)) throw FileError("Source file changed during upload: "+file.file.source);
            }
            if(m_statvfs && file.size>SpaceCheckThreshold) {
                file.spaceDeadline=QDeadlineTimer(SpaceCheckMilliseconds,Qt::PreciseTimer);
                issue(file,Space,200,str("statvfs@openssh.com")+pathBytes(QFileInfo(file.file.target).path()));
            } else openUpload(file);
        } else {
#ifdef Q_OS_WIN
            const QFileInfo local(file.file.target);
            if (local.isSymLink() || (local.exists() && (!local.isFile() || !file.file.replace)))
                throw FileError("Destination changed during transfer: " + file.file.target);
            file.output=std::make_unique<WinPlatform::DownloadFile>(file.file.target,file.file.approved);
#else
            auto parents=localParents(destinationDirectory->descriptor,parentNames(file.file.target),file.file.target);
            file.output=std::make_unique<LocalDownload>(parents->descriptor,file.file.target,file.file.entry.mode,file.file.approved);
#endif
            file.size = file.file.entry.size;
            issue(file, Opening, 3, pathBytes(file.file.source) + u32(1) + u32(0));
        }
        progress(file.file.source, 0, file.size);
    };
    const auto writeNext = [&](Active &file) {
        check();
        bool last = next >= files.size();
        for (const auto &other : active) if (other.get() != &file && !other->file.source.isEmpty()) last = false;
        const auto room = requestRoom(window.requests());
        while (!file.eof && (last ? pending.size() < room : file.writes < qMax<qsizetype>(1,room/concurrentFiles))) {
            check(); const auto data=file.input->read(m_block);
            if (file.input->error()!=QFileDevice::NoError) throw FileError(file.input->errorString());
            if (data.isEmpty()) {file.eof=true; break;}
            if (quint64(data.size())>file.size-file.issued) throw FileError("Source file changed during upload: " + file.file.source);
            const auto offset=file.issued; file.issued+=data.size(); ++file.writes;
            issue(file,Writing,6,str(file.handle)+u64(offset)+str(data),data.size());
        }
        if (file.eof && !file.writes) {
            if (file.offset != file.size || !unchanged(file.input->handle(), file.source))
                throw FileError("Source file changed during upload: " + file.file.source);
#ifdef Q_OS_WIN
            const quint32 defaultMode=0644;
#else
            const quint32 defaultMode=0666;
#endif
            const quint32 mode = file.file.replace ? replacementMode(file.source.st_mode, file.file.entry.mode)
                : file.source.st_mode & defaultMode & 0666;
            if(file.ticket) issue(file,UploadChecked,8,str(file.handle));
            else issue(file, Permissions, 10, str(file.handle) + replacementAttributes(file.file.replace, file.file.entry, mode));
        }
    };
    const auto readNext = [&](Active &file) {
        check();
        bool last = next >= files.size();
        for (const auto &other : active) if (other.get() != &file && !other->file.source.isEmpty()) last = false;
        const auto room = requestRoom(window.requests());
        const auto share = qMax<qsizetype>(1,last ? room : room/concurrentFiles);
        const auto limit = quint64(share) * m_block;
        while (file.issued < file.size && file.issued-file.offset < limit && (last ? pending.size() < room : file.reads < share)) {
            const auto count = quint32(qMin(qMin(quint64(m_block),limit-(file.issued-file.offset)),file.size-file.issued));
            ++file.reads; issue(file, Reading, 5, str(file.handle) + u64(file.issued) + u32(count), count, file.issued);
            file.issued += count;
        }
        if (!file.reads && !file.probe && file.offset == file.size) {
            file.probe = true; ++file.reads;
            issue(file, Reading, 5, str(file.handle) + u64(file.size) + u32(m_block), m_block, file.size);
        }
    };
    const auto settle = [&] {
        const QDeadlineTimer deadline(5000,Qt::PreciseTimer);
        const auto consume = [&](quint32 id,const QByteArray &packet) {
            const auto reply=pending.take(id);
            if (!reply.file || !transferReply(reply.type,packet)) return false;
            if (reply.type==3 && quint8(packet[0])==102) {
                Reader reader{packet};
                reader.byte();
                reply.file->handle=reader.string();
            } else if (reply.type==4) {
                m_uploadHandles.remove(reply.file->temporary);
                reply.file->handle.clear();
            }
            return true;
        };
        if (m_ignoredSpaceReplies.size()>=64 || !drainTransfer(consume,deadline) || !pending.isEmpty()) return false;
        try {
            for (const auto &file:active)
                if (!file->handle.isEmpty()) closeHandle(file->handle,deadline);
        } catch (const FileError &) { return false; }
        return alive() && idle();
    };
    try {
        for (int i = 0; i < parallel && next < files.size(); ++i) {
            active.push_back(std::make_unique<Active>()); begin(*active.back());
        }
        while (!pending.isEmpty()) {
            QDeadlineTimer deadline=QDeadlineTimer::Forever;
            for(const auto &file:active) if(file->stage==Space && file->spaceDeadline<deadline) deadline=file->spaceDeadline;
            recoverable=false;
            auto packet = receive(60000,deadline,true);
            if(packet.isEmpty()) {
                recoverable=true;
                QVector<Active *> expired;
                for(auto entry=pending.begin();entry!=pending.end();) {
                    auto *file=entry->file;
                    if(file->stage==Space && file->spaceDeadline.hasExpired()) {
                        m_ignoredSpaceReplies.insert(entry.key()); expired.append(file); entry=pending.erase(entry); m_statvfs=false;
                    } else ++entry;
                }
                for(auto *file:expired) openUpload(*file);
                continue;
            }
            Reader envelope{packet}; envelope.byte(); const auto id = envelope.number();
            const auto response=pending.take(id);
            auto *file = response.file;
            if (!file) throw FileError("Unexpected SFTP response identifier.");
            packet.remove(1, 4); Reader reader{packet};
            recoverable=transferReply(response.type,packet);
            switch (file->stage) {
            case Space:
                verifyUploadSpace(packet,file->file.target,file->size); openUpload(*file); break;
            case UploadDirectory:
                status(packet,file->directory);m_uploadCandidates.insert(file->temporary);
                issue(*file,Opening,3,pathBytes(file->temporary)+u32(2|8|32)+u32(4)+u32(0600));break;
            case Opening:
                if (reader.byte() != 102) { status(packet, file->file.source); throw FileError("Expected an SFTP file handle."); }
                file->handle = reader.string();
                if (upload && file->ticket) issue(*file,UploadOpened,8,str(file->handle));
                else if (upload) writeNext(*file);
                else issue(*file, Validating, 8, str(file->handle));
                break;
            case UploadOpened:
                if(reader.byte()!=105) {status(packet,file->temporary);throw FileError("Invalid file attributes reply.");}
                file->uploaded=reader.attributes();
                if(!file->uploaded.regular() || !file->uploaded.hasSize || file->uploaded.size)
                    throw FileError("Invalid file attributes reply.");
                issue(*file,UploadFolder,7,pathBytes(file->directory));break;
            case UploadFolder:
            case UploadFinalFolder: {
                if(reader.byte()!=105) {status(packet,file->directory);throw FileError("Invalid file attributes reply.");}
                const auto folder=reader.attributes();
                if(!folder.directory() || (folder.mode&0077) || (file->uploaded.hasOwner && (!folder.hasOwner || folder.uid!=file->uploaded.uid)))
                    throw FileError(I18n::text("Could not verify the upload."));
                issue(*file,file->stage==UploadFolder?UploadNamed:UploadFinalNamed,7,pathBytes(file->temporary));break;
            }
            case UploadNamed:
            case UploadFinalNamed: {
                if(reader.byte()!=105) {status(packet,file->temporary);throw FileError("Invalid file attributes reply.");}
                const auto named=reader.attributes();
                if(!named.sameVersion(file->uploaded)) throw FileError(I18n::text("Could not verify the upload."));
                if(file->stage==UploadNamed) {
                    if(file->uploaded.hasOwner && !(file->uploaded.mode&0077)) file->ticket->save({file->temporary,
                        QFileInfo(file->file.source).absoluteFilePath(),file->digest,file->size,file->uploaded.uid,file->uploaded.gid});
                    writeNext(*file);break;
                }
#ifdef Q_OS_WIN
                const quint32 defaultMode=0644;
#else
                const quint32 defaultMode=0666;
#endif
                const auto mode=file->file.replace?replacementMode(file->source.st_mode,file->file.entry.mode):file->source.st_mode&defaultMode&0666;
                issue(*file,Permissions,10,str(file->handle)+replacementAttributes(file->file.replace,file->file.entry,mode));break;
            }
            case UploadChecked: {
                if(reader.byte()!=105) {status(packet,file->temporary);throw FileError("Invalid file attributes reply.");}
                const auto entry=reader.attributes();
                if(!entry.regular() || !entry.hasSize || entry.size!=file->size || !unchanged(file->input->handle(),file->source)
                    || entry.hasOwner!=file->uploaded.hasOwner || (entry.hasOwner && (entry.uid!=file->uploaded.uid || entry.gid!=file->uploaded.gid)))
                    throw FileError(I18n::text("Could not verify the upload."));
                file->uploaded=entry;issue(*file,UploadFinalFolder,7,pathBytes(file->directory));break;
            }
            case Validating:
            case Verifying: {
                if (reader.byte() != 105) { status(packet, file->file.source); throw FileError("Invalid file attributes reply."); }
                const auto entry = reader.attributes();
                if (!entry.regular() || entry.size != file->size || entry.modified != file->file.entry.modified)
                    throw FileError("Remote file changed during download: " + file->file.source);
                if (file->stage == Verifying) issue(*file, Closing, 4, str(file->handle));
                else readNext(*file);
                break;
            }
            case Reading:
                --file->reads;
                if (code(packet) == 1) {
                    if (response.offset != file->size || file->offset != file->size || file->reads)
                        throw FileError("Remote file changed during download: " + file->file.source);
                    issue(*file, Verifying, 8, str(file->handle));
                } else {
                    if (reader.byte() != 103) { status(packet, file->file.source); throw FileError("Invalid SFTP data reply."); }
                    auto data = reader.string();
                    if (data.isEmpty() || quint64(data.size()) > response.bytes || response.offset + quint64(data.size()) > file->size)
                        throw FileError("Remote file changed during download: " + file->file.source);
                    if (quint64(data.size()) < response.bytes) {
                        const auto rest = response.offset + quint64(data.size());
                        ++file->reads; issue(*file, Reading, 5, str(file->handle) + u64(rest) + u32(quint32(response.bytes) - quint32(data.size())),
                                             response.bytes - quint64(data.size()), rest);
                    }
                    file->early.insert(response.offset, std::move(data));
                    for (auto piece = file->early.find(file->offset); piece != file->early.end(); piece = file->early.find(file->offset)) {
                        const QByteArray chunk = piece.value(); file->early.erase(piece);
                        if (file->output->stream.write(chunk) != chunk.size()) throw FileError(file->output->stream.errorString());
                        file->offset += quint64(chunk.size());
                        confirmedBytes(quint64(chunk.size()));
                    }
                    progress(file->file.source, file->offset, file->size);
                    readNext(*file);
                }
                break;
            case Writing:
                status(packet, file->temporary); file->offset += response.bytes; --file->writes;
                confirmedBytes(response.bytes);
                progress(file->file.source, file->offset, file->size); writeNext(*file); break;
            case Permissions:
                try { status(packet, file->temporary); }
                catch (const FileError &error) {
                    if (error.statusCode != 0 && upload && file->file.replace && file->file.entry.hasOwner) throw FileError(ownerRefused(file->file.target), error.statusCode);
                    throw;
                }
                issue(*file, Closing, 4, str(file->handle)); break;
            case Closing:
                status(packet, file->file.source); file->handle.clear();
                m_uploadHandles.remove(file->temporary);
                if (upload) issue(*file, TargetChecked, 7, pathBytes(file->file.target));
                else {
                    check();
                    file->output->commit();
                    file->stage = Finished;
                }
                break;
            case TargetChecked: {
                const bool present = code(packet) != 2; RemoteEntry now;
                if (present) { if (reader.byte() != 105) { status(packet, file->file.target); throw FileError("Invalid file attributes reply."); } now = reader.attributes(); }
                if (present != file->file.replace || (present && !now.sameVersion(file->file.entry)))
                    throw FileError("Destination changed during transfer: " + file->file.target);
                const auto body = pathBytes(file->temporary) + pathBytes(file->file.target);
                issue(*file, Renaming, file->file.replace ? 200 : 18, file->file.replace ? str("posix-rename@openssh.com") + body : body);
                break;
            }
            case Renaming:
                status(packet, file->file.target);uploadFinished(file->temporary);
                if (!file->file.replace) noteNewUpload(file->file.target,false);
                if(file->ticket && file->ticket->present) {try {file->ticket->erase();} catch(const std::exception &) {}}
                file->temporary.clear();
                if(!file->directory.isEmpty()) issue(*file,UploadRemoved,15,pathBytes(file->directory));
                else file->stage=Finished;
                break;
            case UploadRemoved:
                m_uploadDirectories.remove(file->directory);m_uploadDirectoryCandidates.remove(file->directory);
                file->stage=Finished;break;
            case Finished: throw FileError("Unexpected SFTP response.");
            }
            if (file->stage == Finished) {
                progress(file->file.source, file->size, file->size);
                *file = Active{};
                if (next < files.size()) begin(*file);
            }
        }
        bool unfinished = next < files.size();
        for (const auto &file : active) unfinished = unfinished || !file->file.source.isEmpty();
        if (unfinished) throw FileError("SFTP transfer stopped before every file was finished.");
        m_protocolUsable=true;
    } catch (const std::exception &error) {
        if(upload && m_cancel.load()) {
            cleanupUploads();
            for(const auto &file:active) if(file->ticket && file->ticket->present && m_removedUploads.contains(file->temporary)) {
                try {file->ticket->erase();} catch(const std::exception &) {}
            }
            if(m_resumeOptions) throw FileError(canceledText());
        }
        QString message = QString::fromUtf8(error.what());
        for (const auto &file : active) if (!file->temporary.isEmpty()) message += "\nIncomplete upload may remain at: " + file->temporary;
        if (!recoverable || m_cancel.load() || !settle()) {
            m_protocolUsable=false;
            signalSshProcessGroup(m_process);
            m_process.kill(); m_process.waitForFinished(1000);
        }
        throw FileError(message);
    }
}

quint64 SftpClient::fileSystem(const QString &path) {
    if(!m_fileSystems) return 0;
    const auto packet=request(200,str("statvfs@openssh.com")+pathBytes(path));
    Reader reply{packet};
    if(reply.byte()!=201 || packet.size()!=89) return 0;
    for(int field=0;field<8;++field) reply.large();
    return reply.large();
}
void SftpClient::mountCheck(const QString &path,quint64 here,quint64 above) {
    if(here && above && here!=above) throw FileError(I18n::text("This folder is mounted and cannot be deleted.")+'\n'+path);
}
void SftpClient::scan(const QString &path,const Progress &progress,bool items) {
    std::function<void(const QString &,int,const RemoteEntry *,quint64)> visit=[&](const QString &current,int depth,const RemoteEntry *known,quint64 above) {
        check();
        if(!current.startsWith('/') || !safeName(current.section('/',-1)) || depth>128)
            throw FileError("Invalid deletion path or maximum folder nesting exceeded.");
        RemoteEntry entry=known ? *known : RemoteEntry{};
        if((!known || !(entry.mode&0170000) || (!items && entry.regular() && !entry.hasSize)) && !stat(current,entry))
            throw FileError("Item no longer exists: "+current);
        if(!items && !entry.directory() && !entry.regular())
            throw FileError("Symbolic links and special files cannot be duplicated: "+current);
        if(progress) progress(current,0,items || !entry.regular() ? 1 : qMax<quint64>(1,entry.size));
        quint64 here=0;
        if(items && entry.directory()) {
            here=fileSystem(current);
            if(!depth) above=fileSystem(current.left(current.lastIndexOf('/')).isEmpty() ? QStringLiteral("/") : current.left(current.lastIndexOf('/')));
            mountCheck(current,here,above);
        }
        if(entry.directory()) listEntries(current,[&](const RemoteEntry &child) { visit(join(current,child.name),depth+1,&child,here); });
    };
    visit(path,0,nullptr,0);
}

void SftpClient::remove(const QString &path, int depth, const Progress &progress, bool folders, quint64 above) {
    check();
    if (!path.startsWith('/') || !safeName(path.section('/',-1)) || depth>128)
        throw FileError("Invalid deletion path or maximum folder nesting exceeded.");
    RemoteEntry entry;
    if (!stat(path,entry)) throw FileError("Item no longer exists: "+path);
    if(entry.directory()) {
        if(!folders) throw FileError(I18n::text("The selection changed. Select the items again.")+'\n'+path);
        const auto here=fileSystem(path);
        if(!depth) above=fileSystem(path.left(path.lastIndexOf('/')).isEmpty() ? QStringLiteral("/") : path.left(path.lastIndexOf('/')));
        mountCheck(path,here,above);
        listEntries(path,[&](const RemoteEntry &child) { remove(join(path,child.name),depth+1,progress,true,here); });
        status(request(15,pathBytes(path)),path);
    } else status(request(13,pathBytes(path)),path);
    if(progress) progress(path,1,1);
}
void SftpClient::rename(const QString &path, const QString &name) {
    if (!path.startsWith('/') || !safeName(path.section('/',-1)) || !safeName(name))
        throw FileError("Enter a filename without a path.");
    const QString target=join(path.left(path.lastIndexOf('/')).isEmpty()?QString("/"):path.left(path.lastIndexOf('/')),name);
    if(target==path) return;
    RemoteEntry existing;
    if(stat(target,existing)) throw FileError("A file or folder with this name already exists: "+target);
    status(request(18,pathBytes(path)+pathBytes(target)),target);
}

void SftpClient::duplicateTree(const QString &path,const QString &target,const Progress &progress,int depth) {
    check(); if (depth>128) throw FileError("Maximum folder nesting exceeded.");
    RemoteEntry source;
    if (!stat(path,source) || (!source.regular() && !source.directory()))
        throw FileError("Symbolic links and special files cannot be duplicated: "+path);
    if (source.directory()) {

        status(request(14,pathBytes(target)+u32(4)+u32(0700)),target);
        listEntries(path,[&](const RemoteEntry &child) { duplicateTree(join(path,child.name),join(target,child.name),progress,depth+1); });
        if (depth>0) chmod(target,source.mode&0777);
        if(progress) progress(path,1,1);
        return;
    }
    QByteArray input,output;
    try {
        input=handle(3,pathBytes(path)+u32(1)+u32(0));
        const auto differs=[](const RemoteEntry &a,const RemoteEntry &b) { return a.hasSize && a.hasModified && b.hasSize && b.hasModified && !a.sameVersion(b); };
        const auto attributes=[&](const QByteArray &value) {
            const auto packet=request(8,str(value)); Reader reply{packet};
            if(reply.byte()!=105) { status(packet,path); throw FileError("Invalid file attributes reply."); }
            return reply.attributes();
        };
        const auto opened=attributes(input);
        if(differs(opened,source)) throw FileError("Source file changed during duplication: "+path);
        output=handle(3,pathBytes(target)+u32(2|8|32)+u32(4)+u32(0600));
        quint64 offset=0; if(progress) progress(path,0,qMax<quint64>(1,source.size));
        for (;;) {
            auto packet=request(5,str(input)+u64(offset)+u32(32768)); if(code(packet)==1) break;
            Reader r{packet}; if(r.byte()!=103){status(packet,path);throw FileError("Invalid SFTP data reply.");}
            const auto data=r.string();
            if(data.isEmpty() || data.size()>32768 || quint64(data.size())>source.size-offset)
                throw FileError("Source file changed during duplication: "+path);
            status(request(6,str(output)+u64(offset)+str(data)),target); offset+=data.size(); if(progress) progress(path,offset,qMax<quint64>(1,source.size));
        }
        { RemoteEntry named;
          if(differs(attributes(input),opened) || !stat(path,named) || differs(named,opened))
              throw FileError("Source file changed during duplication: "+path); }
        closeHandle(input); input.clear(); closeHandle(output); output.clear();
        if(offset!=source.size) throw FileError("Source file changed during duplication: "+path);
        chmod(target,source.mode & 0777);
        if(progress) progress(path,qMax<quint64>(1,offset),qMax<quint64>(1,offset));
    } catch (...) {
        if (!m_cancel.load() && alive()) for (const auto &h:{input,output}) if (!h.isEmpty()) { try {closeHandle(h);} catch (...) {} }
        throw;
    }
}
void SftpClient::removeDuplicateTree(const QString &path,quint32 owner,int depth) {
    check(); if (depth>129) throw FileError("Maximum folder nesting exceeded.");
    RemoteEntry entry; if (!stat(path,entry)) return;
    if (!entry.hasOwner || entry.uid!=owner) throw FileError("Temporary item has a different owner: "+path);
    if (entry.directory()) {
        chmod(path,(entry.mode&0777)|0700);
        listEntries(path,[&](const RemoteEntry &child) { removeDuplicateTree(join(path,child.name),owner,depth+1); });
        status(request(15,pathBytes(path)),path);
    } else status(request(13,pathBytes(path)),path);
}

QString SftpClient::duplicate(const QString &path,const Progress &progress) {
    check(); RemoteEntry source;
    if(!path.startsWith('/') || !safeName(path.section('/',-1)) || !stat(path,source) || (!source.regular() && !source.directory()))
        throw FileError("Only regular files and folders can be duplicated: "+path);
    const QString parent=path.left(path.lastIndexOf('/')).isEmpty()?QString("/"):path.left(path.lastIndexOf('/'));
    const QString name=path.section('/',-1);

    const QString staging=join(parent,".nito-duplicate-"+QUuid::createUuid().toString(QUuid::WithoutBraces));
    status(request(14,pathBytes(staging)+u32(4)+u32(0700)),staging);
    const QString temporary=join(staging,"copy");
    RemoteEntry stage;
    bool stageKnown=false;
    try {
        stageKnown=stat(staging,stage) && stage.directory() && stage.hasOwner && (stage.mode&0077)==0;
        duplicateTree(path,temporary,progress,0);
        for(int number=1;number<=100000;++number){
            check(); const QString target=join(parent,FileOperations::duplicateName(name,number,source.directory()));
            RemoteEntry existing; if(stat(target,existing)) continue;
            const auto reply=request(18,pathBytes(temporary)+pathBytes(target));
            if(code(reply)==0) {
                try { if (source.directory()) chmod(target,source.mode&0777); }
                catch (const FileError &failure) { throw FileError(failure.message+"\nDuplicate created at: "+target); }
                status(request(15,pathBytes(staging)),staging);
                return target;
            }
            if(stat(target,existing)) continue;
            status(reply,target);
        }
        throw FileError("Could not find an unused duplicate name.");
    } catch(const FileError &e) {
        bool remains=true;
        if (stageKnown && alive() && protocolUsable()) {
            const QScopedValueRollback<bool> cleanup(m_duplicateCleanup,true); m_cleanupDeadline=QDeadlineTimer(5000);
            try { removeDuplicateTree(staging,stage.uid,0); remains=false; } catch (...) {}
        }
        throw FileError(e.message+(remains?"\nIncomplete duplicate may remain at: "+staging:QString()));
    }
}
QString SftpClient::archive(const QString &path, const Progress &progress) {
    if (sftpOnly()) throw FileError(I18n::text("Not available for an SFTP-only profile."));
    check();
    RemoteEntry source;
    if (!path.startsWith('/') || !safeName(path.section('/', -1)) || !stat(path, source)
        || (!source.regular() && !source.directory()))
        throw FileError("Only regular files and folders can be archived: " + path);
    if (!archiveSupported()) throw FileError("This server does not support creating archives.");
    const QString canonical = realPath(path);
    if (canonical != path) throw FileError("The archive source path changed. Refresh the folder and try again.");
    if (!stat(canonical, source) || (!source.regular() && !source.directory()))
        throw FileError("Only regular files and folders can be archived: " + path);
    const QString parent = canonical.left(canonical.lastIndexOf('/')).isEmpty()
        ? QStringLiteral("/") : canonical.left(canonical.lastIndexOf('/'));
    const QString name = canonical.section('/', -1);
    if (!safeName(name)) throw FileError("Invalid archive source path.");
    const QString nonce = QUuid::createUuid().toString(QUuid::WithoutBraces);
    const QString staging = join(parent, ".nito-archive-" + nonce);
    const QString temporary = join(staging, "archive.tar");
    const QByteArray prefix = ("NITO_ARCHIVE_" + nonce + ':').toLatin1();
    status(request(14, pathBytes(staging) + u32(4) + u32(0700)), staging);
    bool remains = true;
    try {
        const QString script = QStringLiteral(
            "set -f\numask 077\nunset TAR_OPTIONS TAPE GZIP BZIP BZIP2 XZ_OPT XZ_DEFAULTS ZSTD_CLEVEL\n"
            "LC_ALL=C\nexport LC_ALL\narchive=%1\nstaging=%2\npid=\nok=0\n"
            "cleanup() {\ntrap '' HUP INT TERM\n"
            "if [ -n \"$pid\" ]; then kill \"$pid\" 2>/dev/null; wait \"$pid\" 2>/dev/null; fi\n"
            "if [ \"$ok\" != 1 ]; then rm -f \"$archive\"; rmdir \"$staging\"; fi\n}\n"
            "trap 'cleanup' 0\ntrap 'exit 125' HUP INT TERM\n"
            "cd %3 || exit 1\n"
            "(set -C; exec 3>\"$archive\" || exit 1; exec tar cf - %4 >&3) &\npid=$!\n"
            "while kill -0 \"$pid\" 2>/dev/null; do\n"
            "if [ -f \"$archive\" ]; then bytes=$(%6 \"$archive\") || exit 1; printf '%5%s\\n' \"$bytes\"; fi\n"
            "sleep 1\ndone\n"
            "wait \"$pid\"\nresult=$?\npid=\n[ \"$result\" = 0 ] || exit \"$result\"\n"
            "bytes=$(%6 \"$archive\") || exit 1\nprintf '%5%s\\n' \"$bytes\"\n"
            "ok=1\nprintf '%5DONE\\n'\n")
            .arg(shellQuoteArg(temporary), shellQuoteArg(staging), shellQuoteArg(parent),
                 shellQuoteArg("./" + name), QString::fromLatin1(prefix),
                 m_archiveBsdStat ? QStringLiteral("stat -f %z") : QStringLiteral("stat -c %s"));
        QByteArray buffer;
        quint64 amount = 0;
        bool finished = false;
        QString diagnostics;
        if (progress) progress(canonical, 0, 0);
        const int result = archiveCommand(script, [&](const QByteArray &bytes) {
            buffer += bytes;
            if (buffer.size() > 65536) throw FileError("Invalid server archive progress reply.");
            bool grew = false;
            for (;;) {
                const auto end = buffer.indexOf('\n');
                if (end < 0) break;
                const auto line = buffer.left(end).trimmed(); buffer.remove(0, end + 1);
                if (!line.startsWith(prefix)) continue;
                const auto value = line.mid(prefix.size());
                if (value == "DONE") { finished = true; continue; }
                bool valid = false;
                const quint64 current = value.toULongLong(&valid);
                if (!valid || current < amount) throw FileError("Invalid server archive progress reply.");
                grew = grew || current > amount; amount = current;
                if (progress) progress(canonical, amount, 0);
            }
            return grew;
        }, diagnostics, 6 * 60 * 60 * 1000, 120000);
        if (result != 0 || !finished)
            throw FileError("The server could not create the archive." + (diagnostics.isEmpty() ? QString() : '\n' + diagnostics));
        check();
        RemoteEntry archived;
        if (!stat(temporary, archived) || !archived.regular() || archived.size != amount || amount == 0)
            throw FileError("The server archive could not be verified.");
        for (int number = 0; number <= 100000; ++number) {
            check();
            const QString target = join(parent, name + (number ? '-' + QString::number(number) : QString()) + ".tar");
            RemoteEntry existing;
            if (stat(target, existing)) continue;
            const auto reply = request(18, pathBytes(temporary) + pathBytes(target));
            if (code(reply) == 0) {
                remains = false;
                status(request(15, pathBytes(staging)), staging);
                if (progress) progress(target, amount, amount);
                return target;
            }
            if (stat(target, existing)) continue;
            status(reply, target);
        }
        throw FileError("Could not find an unused archive name.");
    } catch (const FileError &error) {
        if (!m_cancel.load() && alive() && m_protocolUsable) {
            try {
                RemoteEntry pending;
                if (stat(temporary, pending)) status(request(13, pathBytes(temporary)), temporary);
                if (stat(staging, pending)) status(request(15, pathBytes(staging)), staging);
                remains = false;
            } catch (...) {}
        }
        throw FileError(error.message + (remains ? "\nAn incomplete archive may remain at: " + staging : QString()));
    }
}
