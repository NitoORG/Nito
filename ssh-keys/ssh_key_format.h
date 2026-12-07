#pragma once
#include <QChar>
#include <QByteArray>
#include <QByteArrayView>
#include <QString>
#include <openssl/obj_mac.h>
namespace SshKeyFormat {
struct EcdsaCurve { const char *algorithm; const char *name; int nid; int bits; };
inline constexpr EcdsaCurve EcdsaCurves[] = {
    {"ecdsa-sha2-nistp256", "nistp256", NID_X9_62_prime256v1, 256},
    {"ecdsa-sha2-nistp384", "nistp384", NID_secp384r1, 384},
    {"ecdsa-sha2-nistp521", "nistp521", NID_secp521r1, 521}
};
const EcdsaCurve *ecdsaCurve(QByteArrayView algorithm);
constexpr bool supportedRsaBits(int bits) { return bits == 3072 || bits == 4096; }
QString managedRelativePath(const QString &path);
bool supportedType(const QByteArray &type);
bool positiveMpint(QByteArrayView value, qsizetype maximumSize);
int rsaBits(QByteArrayView exponent, QByteArrayView modulus);
bool takeString(const QByteArray &bytes,qsizetype &position,QByteArray &value);
QByteArray publicBlob(const QByteArray &text, int *keyBits = nullptr);
QByteArray privatePublicBlob(const QByteArray &text);
}
