#pragma once
#include <QChar>
#include <QByteArray>
#include <QString>
#include "ssh_keys.h"

namespace SshKeyValidation {
bool verify(const SshKey &key, const QByteArray &privatePassphrase, QString *error, bool archive = false);
bool encryptedPrivate(const QByteArray &privateKey);
bool plaintextMatches(const QByteArray &payload, const QByteArray &publicBlob);
QByteArray protectTemporary(const QByteArray &privateKey, const QByteArray &passphrase, QString *error = nullptr);
}
