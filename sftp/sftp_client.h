#pragma once
#include <QChar>
#include <QByteArray>
#include <QDeadlineTimer>
#include <QProcess>
#include <QProcessEnvironment>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QVector>
#include "profile.h"
#include "trusted_servers.h"
#include "upload_resume.h"
#include "native_file.h"
#include <functional>
#include <memory>
#include <atomic>
#include <stdexcept>
#include <limits>

struct RemoteEntry {
    QString name;
    quint64 size = 0;
    quint32 mode = 0, modified = 0, uid = 0, gid = 0;
    bool hasOwner = false, hasSize = false, hasModified = false;
    bool sameVersion(const RemoteEntry &other) const {
        return hasSize && hasModified && other.hasSize && other.hasModified
            && regular() && other.regular() && size == other.size && modified == other.modified && mode == other.mode
            && hasOwner == other.hasOwner && (!hasOwner || (uid == other.uid && gid == other.gid));
    }
    bool directory() const { return (mode & 0170000) == 0040000; }
    bool regular() const { return (mode & 0170000) == 0100000; }
};
struct FileError : std::runtime_error {
    static constexpr quint32 AlreadyExistsStatus = 11;
    QString message;
    quint32 statusCode = 0;
    explicit FileError(const QString &text, quint32 code = 0) : std::runtime_error(text.toStdString()), message(text), statusCode(code) {}
};
struct FileTextError : FileError {
    using FileError::FileError;
};

class SftpClient {
public:
    using Progress = std::function<void(const QString &, quint64, quint64)>;
    using Overwrite = std::function<bool(const QString &)>;
    SftpClient(const Profile &, const QProcessEnvironment &, std::atomic_bool &cancel,
               const QString &program = {});
    ~SftpClient();
    bool alive() const;
    void observeDisconnection(QObject *context, std::function<void()> callback);
    bool protocolUsable() const { return m_protocolUsable; }
    bool idle() const {
        return m_protocolUsable && m_buffer.isEmpty() && (m_outstanding - m_ignoredSpaceReplies).isEmpty()
            && m_openHandles.isEmpty() && m_uploadHandles.isEmpty();
    }
    bool settleAfterCancel();
    QString realPath(const QString &path, QDeadlineTimer deadline = QDeadlineTimer::Forever);
    QVector<RemoteEntry> list(const QString &path, QDeadlineTimer deadline = QDeadlineTimer::Forever);
    bool stat(const QString &path, RemoteEntry &result, QDeadlineTimer deadline = QDeadlineTimer::Forever);
    QString duplicate(const QString &path, const Progress &progress);
    bool archiveSupported();
    void setSftpOnly(bool value);
    void setSftpOnlyState(std::shared_ptr<std::atomic_bool>);
    QString archive(const QString &path, const Progress &progress);
    void scan(const QString &path, const Progress &progress, bool items = false);
    void remove(const QString &path, int depth = 0, const Progress &progress = {}, bool folders = true, quint64 above = 0);
    void rename(const QString &path, const QString &name);
    void chmod(const QString &path, quint32 mode);
    void chown(const QString &path, quint32 uid, quint32 gid);
    QByteArray readSmallFile(const QString &path, qsizetype maximum = 1024 * 1024,
                             QDeadlineTimer deadline = QDeadlineTimer::Forever);
    QByteArray readFirstLine(const QString &path, qsizetype maximum, QDeadlineTimer deadline);
    QByteArray readEditorFile(const QString &path, QDeadlineTimer deadline = QDeadlineTimer::Forever,
                              qsizetype maximum = 8 * 1024 * 1024, RemoteEntry *snapshot = nullptr, const Progress &progress = {});
    QByteArray readImageFile(const QString &path, QDeadlineTimer deadline = QDeadlineTimer::Forever,
                             qsizetype maximum = 64 * 1024 * 1024, RemoteEntry *snapshot = nullptr, const Progress &progress = {});
    void createEditorFile(const QString &path);
    void createDirectory(const QString &path);
    QString saveSmallFile(const QString &path, const QString &originalDigest, const QByteArray &text, const Progress &, RemoteEntry *saved = nullptr);
    QString checksum(const QString &path);
    void prepareUploadResume(UploadResume::Options &);
    using PlanObserver = std::function<void(const QString &source, const QString &target, quint64 size)>;
    void transferFiles(bool upload, const QStringList &sources, const QString &destination, int parallel,
                       const Progress &, const Overwrite &, UploadResume::Options *resume = nullptr, const PlanObserver &planned = {});
    void upload(const QString &local, const QString &remote, const Progress &, const Overwrite &, int depth = 0);
    void download(const QString &remote, const QString &local, const Progress &, const Overwrite &, int depth = 0);
    static bool safeName(const QString &name);
    static QString join(const QString &directory, const QString &name);
private:
    QByteArray readVerifiedFile(const QString &, QDeadlineTimer, qsizetype, RemoteEntry *, bool, const Progress &);
    TrustedServers::File m_knownHosts;
    QProcess m_process;
    QString m_archiveProgram;
    QStringList m_archiveArguments;
    QProcessEnvironment m_archiveEnvironment;
    std::atomic_bool &m_cancel;
    QByteArray m_buffer;
    QByteArray m_diagnostics;
    quint32 m_block = 32768;
    int m_requests = 64;
    quint32 m_id = 0;
    bool m_posixRename = false;
    bool m_protocolUsable = true;
    bool m_archiveProbed = false, m_archiveSupported = false, m_archiveBsdStat = false;
    bool m_outputRejected = false;
    bool m_hostKeyChanged = false;
    bool m_duplicateCleanup = false;
    QDeadlineTimer m_cleanupDeadline;
    QObject m_outputContext;
    bool m_statvfs = false, m_spaceForRoot = false;
    bool m_fileSystems = false, m_spaceAfterCancel = false;
    QSet<QByteArray> m_openHandles;
    QSet<quint32> m_ignoredSpaceReplies;
    QSet<quint32> m_outstanding,m_spaceRequests;
    QSet<QString> m_uploadCandidates,m_createdUploads,m_removedUploads;
    QHash<quint32,QString> m_uploadOpenRequests;
    QHash<QString,QByteArray> m_uploadHandles;
    QSet<QString> m_uploadDirectoryCandidates,m_uploadDirectories;
    QHash<quint32,QString> m_uploadDirectoryRequests;
    QByteArray m_resumeIdentity;
    UploadResume::Options *m_resumeOptions=nullptr;
    Profile m_connectionProfile;
    std::shared_ptr<std::atomic_bool> m_sftpOnlyState;
    bool sftpOnly() const;
    QString m_connectionProgram;
    bool m_uploadCleanupAttempted=false;
    bool drainTransfer(const std::function<bool(quint32,const QByteArray &)> &, QDeadlineTimer);
    void drainWrites();
    QByteArray uploadBlock(QFile &,quint64,const QString &);
    void writeStatus(const QByteArray &,const QString &);
    struct FileStatus { bool exists=false; RemoteEntry entry; };
    void check();
    void startConnection(const Profile &,const QProcessEnvironment &,const QString &);
    void readLimits();
    void reconnectUpload();
    void collectOutput();
    void collectDiagnostics();
    int archiveCommand(const QString &, const std::function<bool(const QByteArray &)> &, QString &, int, int = 0);
    void send(const QByteArray &packet,bool invalidate=false);
    quint32 nextId();
    QByteArray receive(int timeout = 60000, QDeadlineTimer deadline = QDeadlineTimer::Forever, bool optional = false);
    QByteArray request(quint8 type, const QByteArray &body, QDeadlineTimer deadline = QDeadlineTimer::Forever);
    quint64 fileSystem(const QString &path);
    void mountCheck(const QString &path, quint64 here, quint64 above);
    void status(const QByteArray &packet, const QString &path = {});
    QByteArray handle(quint8 type, const QByteArray &body, QDeadlineTimer deadline = QDeadlineTimer::Forever);
    void closeHandle(const QByteArray &handle, QDeadlineTimer deadline = QDeadlineTimer::Forever);
    void checkUploadSpace(const QString &,quint64,bool force = false);
    qsizetype requestRoom(int window);
    void verifyUploadSpace(const QByteArray &,const QString &,quint64);
    void listEntries(const QString &,const std::function<void(const RemoteEntry &)> &,QDeadlineTimer = QDeadlineTimer::Forever);
    QByteArray readLimitedFile(const QString &, qsizetype, QDeadlineTimer, bool firstLine = false);
    void mkdir(const QString &path, quint32 mode);
    void noteNewUpload(const QString &path, bool directory);
    void inheritFolderRights();
    QVector<QPair<QString,bool>> m_newUploads;
    bool m_collectNewUploads = false;
    void requireNewTarget(const QString &path, bool folder);
    void checkCreationFailure(const QString &path, bool folder, const FileError &failure);
    QVector<FileStatus> statMany(const QStringList &paths);
    void cleanupUploads();
    QString canceledText() const;
    void uploadFinished(const QString &);
    bool uploadDirectory(const QString &,const RemoteEntry &);
    void cleanupUploadDirectory(const QString &);
    QByteArray resumeScope() const;
    bool pendingUpload(const QString &) const;
    QByteArray uploadDigest(QFile &,quint64,const QString &);
    void verifyUpload(const QByteArray &,QFile &,quint64,const QString &,bool complete = false);
    void readPipelined(const QByteArray &handle,quint64 size,const QString &path,QDeadlineTimer deadline,
                       const std::function<void(const QByteArray &)> &deliver,const QString &changed);
    void uploadResumable(QFile &,const QString &,const QString &,const Progress &,bool,quint32,const NativeFile::Stat &,const RemoteEntry *approved = nullptr);
    void uploadFile(const QString &, const QString &, const Progress &, bool replace, quint32 permissions, int parent = -1, const RemoteEntry *approved = nullptr);
    void duplicateTree(const QString &, const QString &, const Progress &, int depth);
    void removeDuplicateTree(const QString &, quint32 owner, int depth);
    void downloadFile(const QString &, const RemoteEntry &, const Progress &, QIODevice &);
#ifndef Q_OS_WIN
    void uploadAt(const QString &, const QString &, int, const Progress &, const Overwrite &, int);
    void downloadAt(const QString &, const QString &, int, const Progress &, const Overwrite &, int);
#endif
};
