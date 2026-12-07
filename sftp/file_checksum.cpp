#include <QChar>
#include "native_file.h"
#include <QCryptographicHash>
#include <QFile>
#include <QFileDevice>
#include <QIODevice>
#include <QString>
#include "file_checksum.h"
#include "sftp_client.h"
#include "i18n.h"
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

QString FileChecksum::local(const QString &path, const std::atomic_bool &cancel) {
    QFile file;
    const int fd = ::open(QFile::encodeName(path).constData(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) throw FileError(I18n::text("Could not read file: ") + path);
    bool attached = false;
    try { attached = file.open(fd,QIODevice::ReadOnly,QFileDevice::AutoCloseHandle); }
    catch (...) { if (!file.isOpen()) ::close(fd); throw; }
    if (!attached) { ::close(fd); throw FileError(file.errorString()); }
    struct stat before{}, after{};
    if (::fstat(fd, &before) || !S_ISREG(before.st_mode) || before.st_size < 0 || before.st_size >= Limit)
        throw FileError(I18n::text("Checksums are available only for regular files smaller than 1 MiB."));
    QCryptographicHash hash(QCryptographicHash::Sha3_256);
    qint64 total = 0;
    for (;;) {
        if (cancel.load()) throw FileError(I18n::text("Canceled"));
        const auto bytes = file.read(qMin<qint64>(32768, Limit - total));
        if (file.error() != QFileDevice::NoError) throw FileError(file.errorString());
        if (bytes.isEmpty()) break;
        total += bytes.size();
        if (total >= Limit) throw FileError(I18n::text("Checksums are available only for regular files smaller than 1 MiB."));
        hash.addData(bytes);
    }
    if (::fstat(fd, &after) || total != before.st_size || before.st_size != after.st_size
        || !NativeFile::sameTimes(before, after))
        throw FileError(I18n::text("File changed while calculating its checksum."));
    return QString::fromLatin1(hash.result().toHex());
}
