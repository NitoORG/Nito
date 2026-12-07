#include "managed_files.h"
#include "temporary_ssh_identity.h"
#include <QChar>
#include <QByteArray>
#include <QByteArrayView>
#include <QCryptographicHash>
#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QtEndian>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <array>
#include <bit>
#include <cstring>
#include <memory>
#include "ssh_keys.h"
#include "ssh_key_format.h"
#include "ssh_key_validation.h"
#include "i18n.h"
#ifdef Q_OS_WIN
#include "windows/win_platform.h"
#endif
namespace SshKeyFormat {
QString managedRelativePath(const QString &path) {
    if (path.size() > 4096 || !QDir::isAbsolutePath(path)) return {};
    for (const auto ch : path) if (ch.unicode() < 32 || ch.unicode() == 127) return {};
    const auto relative = QDir(SshKeys::directory()).relativeFilePath(QDir::cleanPath(QDir::fromNativeSeparators(path)));
    const auto parts = relative.split('/');
    if (QDir::isAbsolutePath(relative) || parts.size() > 64 || !SshKeys::validName(parts.last())) return {};
    for (const auto &part : parts)
        if (part.isEmpty() || part == "." || part == ".." || part.contains('\\')) return {};
    return relative;
}
namespace {
struct Erase { QByteArray &bytes; ~Erase() { if (!bytes.isEmpty()) OPENSSL_cleanse(bytes.data(), size_t(bytes.size())); } };
bool encryptedPayload(const QByteArray &cipher, const QByteArray &kdf, const QByteArray &options,
                      const QByteArray &payload, qsizetype minimumSize) {
    int block = 0;
    if (cipher == "3des-cbc") block = 8;
    else if (cipher == "aes128-cbc" || cipher == "aes192-cbc" || cipher == "aes256-cbc"
        || cipher == "aes128-ctr" || cipher == "aes192-ctr" || cipher == "aes256-ctr") block = 16;
    if (!block || kdf != "bcrypt" || payload.size() < minimumSize || payload.size() % block) return false;
    qsizetype pos = 0;
    QByteArray salt;
    if (!takeString(options, pos, salt) || salt.isEmpty() || options.size() - pos != 4) return false;
    const auto rounds = qFromBigEndian<quint32>(options.constData() + pos);
    return rounds > 0 && rounds <= (1U << 20);
}
bool validPoint(const EcdsaCurve &curve, const QByteArray &encoded) {
    if (encoded.size() != 1 + 2 * ((curve.bits + 7) / 8) || encoded.front() != '\x04') return false;
    const std::unique_ptr<EC_GROUP, decltype(&EC_GROUP_free)> group(EC_GROUP_new_by_curve_name(curve.nid), EC_GROUP_free);
    if (!group) return false;
    const std::unique_ptr<EC_POINT, decltype(&EC_POINT_free)> point(EC_POINT_new(group.get()), EC_POINT_free);
    return point && EC_POINT_oct2point(group.get(), point.get(), reinterpret_cast<const unsigned char *>(encoded.constData()),
        size_t(encoded.size()), nullptr) == 1 && EC_POINT_is_on_curve(group.get(), point.get(), nullptr) == 1;
}
}
const EcdsaCurve *ecdsaCurve(QByteArrayView algorithm) {
    for (const auto &curve : EcdsaCurves) if (algorithm == curve.algorithm) return &curve;
    return nullptr;
}
bool supportedType(const QByteArray &type) {
    return type == "ssh-ed25519" || type == "sk-ssh-ed25519@openssh.com" || type == "ssh-mldsa44-ed25519"
        || type == "ssh-mldsa44-ed25519@openssh.com" || type == "ssh-rsa" || ecdsaCurve(type);
}
bool positiveMpint(QByteArrayView value, qsizetype maximumSize) {
    return !value.isEmpty() && value.size() <= maximumSize && quint8(value.front()) < 128
        && (value.front() != '\0' || (value.size() > 1 && quint8(value[1]) >= 128));
}
int rsaBits(QByteArrayView exponent, QByteArrayView modulus) {
    if (!positiveMpint(exponent, 16) || exponent == "\1" || !(quint8(exponent.back()) & 1)
        || !positiveMpint(modulus, 2049) || !(quint8(modulus.back()) & 1)) return 0;
    if (modulus.front() == '\0') modulus = modulus.sliced(1);
    return int((modulus.size() - 1) * 8) + std::bit_width(quint8(modulus.front()));
}
bool takeString(const QByteArray &bytes, qsizetype &position, QByteArray &value) {
    if (position < 0 || position > bytes.size() || bytes.size() - position < 4) return false;
    const quint32 length = qFromBigEndian<quint32>(bytes.constData() + position);
    if (length > quint64(bytes.size() - position - 4)) return false;
    value = bytes.mid(position + 4, length); position += 4 + qsizetype(length); return true;
}
QByteArray publicBlob(const QByteArray &text, int *keyBits) {
    if (keyBits) *keyBits = 0;
    const auto line = text.trimmed();
    if (line.contains('\n') || line.contains('\r')) return {};
    const auto fields = line.simplified().split(' ');
    if (fields.size() < 2 || !supportedType(fields[0])) return {};
    const auto decoded = QByteArray::fromBase64Encoding(fields[1], QByteArray::AbortOnBase64DecodingErrors);
    if (!decoded) return {};
    const auto &blob = decoded.decoded;
    qsizetype pos = 0;
    QByteArray algorithm, key, application;
    if (!takeString(blob, pos, algorithm) || algorithm != fields[0] || !takeString(blob, pos, key)) return {};
    int bits = 0;
    if (algorithm == "ssh-rsa") {
        QByteArray modulus;
        if (!takeString(blob, pos, modulus)) return {};
        bits = rsaBits(key, modulus);
        if (!supportedRsaBits(bits)) return {};
    } else if (const auto *curve = ecdsaCurve(algorithm)) {
        QByteArray point;
        if (key != curve->name || !takeString(blob, pos, point) || !validPoint(*curve, point)) return {};
        bits = curve->bits;
    } else if (algorithm == "sk-ssh-ed25519@openssh.com") {
        if (key.size() != 32 || !takeString(blob, pos, application) || application.isEmpty()) return {};
    } else if (key.size() != (algorithm == "ssh-ed25519" ? 32 : 1344)) return {};
    if (pos != blob.size()) return {};
    if (keyBits) *keyBits = bits;
    return blob;
}
QByteArray privatePublicBlob(const QByteArray &text) {
    if (text.isEmpty() || text.size() > SshKeys::MaxKeyBytes) return {};
    qsizetype first = 0, last = text.size();
    const auto whitespace = [](unsigned char ch) { return ch == ' ' || (ch >= '\t' && ch <= '\r'); };
    while (first < last && whitespace(static_cast<unsigned char>(text[first]))) ++first;
    while (last > first && whitespace(static_cast<unsigned char>(text[last-1]))) --last;
    const QByteArrayView trimmed(text.constData()+first,last-first);
    const QByteArray begin("-----BEGIN OPENSSH PRIVATE KEY-----"), end("-----END OPENSSH PRIVATE KEY-----");
    if (!trimmed.startsWith(begin) || !trimmed.endsWith(end) || trimmed.size() < begin.size()+end.size()) return {};
    const auto encoded = trimmed.sliced(begin.size(),trimmed.size()-begin.size()-end.size());
    QByteArray body; Erase eraseBody{body}; body.reserve(encoded.size());
    for (const auto ch : encoded) if (ch != '\n' && ch != '\r') body += ch;
    auto decoded = QByteArray::fromBase64Encoding(body, QByteArray::AbortOnBase64DecodingErrors);
    if (!decoded) return {};
    Erase eraseDecoded{decoded.decoded};
    const auto &bytes = decoded.decoded;
    const QByteArray magic("openssh-key-v1\0", 15);
    if (!bytes.startsWith(magic)) return {};
    qsizetype pos = magic.size();
    QByteArray cipher, kdf, options, pub, payload;
    Erase erasePayload{payload};
    if (!takeString(bytes, pos, cipher) || cipher.isEmpty()
        || !takeString(bytes, pos, kdf) || kdf.isEmpty() || !takeString(bytes, pos, options)
        || bytes.size() - pos < 4 || qFromBigEndian<quint32>(bytes.constData() + pos) != 1) return {};
    pos += 4;
    if (!takeString(bytes, pos, pub) || !takeString(bytes, pos, payload)
        || payload.isEmpty() || pos != bytes.size()) return {};
    if (cipher == "none" && (kdf != "none" || !options.isEmpty() || !SshKeyValidation::plaintextMatches(payload,pub))) return {};
    qsizetype publicPosition = 0;
    QByteArray type, publicKey;
    if (takeString(pub, publicPosition, type)) {
        if (type == "ssh-ed25519") {
            if (!takeString(pub, publicPosition, publicKey) || publicKey.size() != 32 || publicPosition != pub.size()) return {};
            if (cipher != "none" && !encryptedPayload(cipher, kdf, options, payload, 131)) return {};
        } else if (type == "ssh-rsa") {
            QByteArray modulus;
            if (!takeString(pub, publicPosition, publicKey) || !takeString(pub, publicPosition, modulus)
                || publicPosition != pub.size()) return {};
            if (supportedRsaBits(rsaBits(publicKey, modulus)) && cipher != "none"
                && !encryptedPayload(cipher, kdf, options, payload, pub.size() + 32)) return {};
        } else if (ecdsaCurve(type) && cipher != "none"
            && !encryptedPayload(cipher, kdf, options, payload, pub.size() + 17)) {
            return {};
        }
    }
    return pub;
}
}
namespace {
bool fail(QString *error,const QString &message) {if(error)*error=message;return false;}
using namespace SshKeyFormat;
bool archiveName(const QString &name) {
    static const QRegularExpression pattern("^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}$");
    static const QSet<QString> reserved{"config", "authorized_keys", "authorized_keys2", "known_hosts", "known_hosts2", "environment", "rc"};
    return pattern.match(name).hasMatch() && !name.endsWith(".pub", Qt::CaseInsensitive) && !reserved.contains(name.toLower());
}
}
bool SshKeys::validName(const QString &name) {
#ifdef Q_OS_WIN
    if (!WinPlatform::safeName(name)) return false;
#endif
    return archiveName(name);
}
QString SshKeys::privateKeyPath(const QString &path, QString *error) {
    SshKey key;
    const bool available = readManaged(path, key, error);
    Erase erase{key.privateKey};
    if (!available) return {};
    return TemporarySshIdentity::materialize(key.sourcePath,key.privateKey,error);
}
QString SshKeys::importPath(const SshKey &key) {
    if (!key.relativePath.isEmpty()) return key.relativePath;

    const int marker = key.sourcePath.indexOf("/.ssh/");
    if (marker >= 0) return key.sourcePath.mid(marker + 6);
    if (key.sourcePath.startsWith("~/.ssh/")) return key.sourcePath.mid(7);
    return key.name + "/" + key.name;
}
bool SshKeys::validateMetadata(const SshKey &key, QString *error, bool archive) {
    const QString relative = importPath(key);
    const QStringList parts = relative.split('/');
    if (relative.size() > 4096 || parts.size() > 64 || parts.last() != key.name)
        return fail(error, I18n::text("Invalid key path in backup."));
    for (const auto &part : parts) {
        if (part.isEmpty() || part == "." || part == ".." || part.contains('\\'))
            return fail(error, I18n::text("Invalid key path in backup."));
        for (const auto ch : part) if (ch.unicode() < 32 || ch.unicode() == 127)
            return fail(error, I18n::text("Invalid key path in backup."));
#ifdef Q_OS_WIN
        if (!archive && !WinPlatform::safeName(part)) return fail(error, I18n::text("Invalid key path in backup."));
#endif
    }
    if (!(archive ? archiveName(key.name) : validName(key.name))) return fail(error, I18n::text("Choose a key filename using letters, digits, dots, underscores or hyphens (without .pub)."));
    if (key.publicKey.size() > MaxKeyBytes || key.privateKey.size() > MaxKeyBytes)
        return fail(error, I18n::text("Key file is too large."));
    return true;
}
bool SshKeys::validate(const SshKey &key, QString *error, bool archive) {
    if (!validateMetadata(key, error, archive)) return false;
    const QByteArray blob = publicBlob(key.publicKey);
    if (blob.isEmpty()) return fail(error, I18n::text("Invalid or unsupported SSH public key: ") + key.name);
    if (!key.privateKey.isEmpty() && privatePublicBlob(key.privateKey) != blob)
        return fail(error, I18n::text("The private key does not match its SSH public key: ") + key.name);
    return true;
}
QString SshKeys::fingerprint(const QByteArray &publicKey) {
    const QByteArray blob = publicBlob(publicKey);
    return blob.isEmpty() ? QString() : "SHA256:" + QString::fromLatin1(QCryptographicHash::hash(blob, QCryptographicHash::Sha256).toBase64(QByteArray::OmitTrailingEquals));
}
QString SshKeys::algorithm(const QByteArray &publicKey, int *keyBits) {
    const auto blob = publicBlob(publicKey, keyBits);
    qsizetype pos = 0;
    QByteArray type;
    return takeString(blob, pos, type) ? QString::fromLatin1(type) : QString();
}
