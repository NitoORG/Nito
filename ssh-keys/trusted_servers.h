#pragma once
#include <QByteArray>
#include <QString>
#include <QVector>
#include <QMap>
#include <memory>

namespace ManagedFiles { struct Data; }
namespace TrustedServers {
using File = std::shared_ptr<const QString>;
struct Entry {
    QString id, host;
    int port = 22;
    QString keyType, fingerprint;
    QString name{};
};
QString directory();
QString directory(const QString &dataDirectory);
QString hostToken(const QString &host, int port);
QString serverId(const QString &host, int port);
bool isStoragePath(const QString &path);
bool isStoragePath(const QString &path, const QString &dataDirectory);
File prepareFile(const QString &host, int port, QString *error = nullptr, const QString &profileName = {});
bool flush(QString *error = nullptr);
bool flush(const QString &dataDirectory, QString *error);
bool prepare(const QString &host, int port, QString *error = nullptr);
QVector<Entry> entries(QString *error = nullptr);
QVector<Entry> entries(const QString &dataDirectory, QString *error = nullptr);
bool revoke(const QString &id, QString *error = nullptr);
bool revoke(const QString &dataDirectory, const QString &id, QString *error = nullptr);
bool rename(const QString &id, const QString &name, QString *error = nullptr);
bool rename(const QString &dataDirectory, const QString &id, const QString &name, QString *error = nullptr);
QByteArray exportData(QString *error = nullptr);
QByteArray exportData(const QString &dataDirectory, QString *error = nullptr);
bool snapshotNames(const QMap<QString, QByteArray> &, int &next, bool &present, QString *error = nullptr);
bool restoreNames(QMap<QString, QByteArray> &, int next, bool present, QString *error = nullptr);
bool snapshotData(const QMap<QString, QByteArray> &, QByteArray &, QString *error = nullptr);
bool restoreSnapshot(const QByteArray &, QMap<QString, QByteArray> &, QString *error = nullptr);
bool splitData(const QByteArray &, QMap<QString, QByteArray> &, QString *error = nullptr);
bool joinData(const QMap<QString, QByteArray> &, QByteArray &, QString *error = nullptr);
bool validateData(const QByteArray &data, QString *error = nullptr);
bool inspectData(const QByteArray &, QVector<Entry> &, QString *error = nullptr);
bool selectData(const QByteArray &, const QVector<Entry> &, QByteArray &, QString *error = nullptr);
bool canImportData(const QString &dataDirectory, const QByteArray &data, QString *error = nullptr);
bool stageImport(const QString &root, ManagedFiles::Data &, const QByteArray &data, QString *error);
bool importData(const QByteArray &data, QString *error = nullptr);
bool importData(const QString &dataDirectory, const QByteArray &data, QString *error = nullptr);
}
