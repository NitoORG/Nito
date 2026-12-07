#pragma once
#include <QByteArray>
#include <QSet>
#include <QString>
#include <QVector>

namespace ServerKeyModel {
inline constexpr qsizetype MaximumFileBytes = 2 * 1024 * 1024;
inline constexpr qsizetype MaximumLineBytes = 64 * 1024;
inline constexpr int MaximumKeys = 4096;
inline constexpr int MaximumLines = 32768;
struct Entry {
    QString path;
    int lineIndex = -1;
    QByteArray rawLine, algorithm, blob, publicKey, options;
    QString fingerprint, comment;
    bool knownAlgorithm = false, certificate = false, authenticationKey = false;
};
struct ParsedFile {
    QString path;
    QByteArray content;
    QVector<Entry> entries;
    QString error;
    bool valid = false;
};
bool parseLine(const QByteArray &, Entry &);
ParsedFile parseFile(const QString &path, const QByteArray &content);
QByteArray canonicalPublicKey(const QByteArray &, const QString &comment = {}, QString *error = nullptr);
bool sameKey(const QByteArray &, const QByteArray &);
bool rewriteFile(const ParsedFile &, const QSet<int> &removedLines, const QVector<QByteArray> &additions,
                 QByteArray &result, QString *error = nullptr);
bool managedFooter(const QByteArray &, QByteArray &result, QString *error = nullptr);
bool consolidateFiles(const QByteArray &primary, const QVector<QByteArray> &secondary,
                      const QVector<QByteArray> &additions, QByteArray &result, QString *error = nullptr);
bool additiveStage(const QByteArray &before, const QByteArray &desired, QByteArray &result, QString *error = nullptr);
bool containsAuthenticationKey(const QByteArray &content, const QByteArray &publicKey);
}
