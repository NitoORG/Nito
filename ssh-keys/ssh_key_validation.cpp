#include <QChar>
#include "ssh_key_validation.h"
#include "ssh_key_format.h"
#include "i18n.h"
#include "secure_memory.h"
#include "qt_secret_memory.h"
#include <QByteArrayView>
#include <QtEndian>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <array>
#include <cstring>
#include <memory>

extern "C" int nito_mldsa44_public(unsigned char *, const unsigned char *);
extern "C" int bcrypt_pbkdf(const char *, size_t, const uint8_t *, size_t, uint8_t *, size_t, unsigned int);

namespace {
void clear(QByteArray &bytes) {
    QtSecretMemory::clear(bytes);
}
struct Erase { QByteArray &bytes; ~Erase() { clear(bytes); } };
bool fail(QString *error, const char *message) {
    if (error) *error = I18n::text(message);
    return false;
}
bool same(QByteArrayView first, QByteArrayView second) {
    return first.size() == second.size()
        && (first.isEmpty() || CRYPTO_memcmp(first.data(), second.data(), size_t(first.size())) == 0);
}
struct Reader {
    QByteArrayView bytes;
    qsizetype position = 0;
    bool number(quint32 &value) {
        if (bytes.size() - position < 4) return false;
        value = qFromBigEndian<quint32>(bytes.data() + position);
        position += 4;
        return true;
    }
    bool field(QByteArrayView &value) {
        quint32 length = 0;
        if (!number(length) || quint64(length) > quint64(bytes.size() - position)) return false;
        value = bytes.sliced(position, length);
        position += length;
        return true;
    }
    bool byte(quint8 &value) {
        if (position >= bytes.size()) return false;
        value = quint8(bytes[position++]);
        return true;
    }
    bool done() const { return position == bytes.size(); }
};
struct Envelope {
    QByteArray bytes;
    QByteArrayView cipher, kdf, options, publicBlob, payload;
    ~Envelope() { clear(bytes); }
};
bool parse(const QByteArray &text, Envelope &envelope) {
    if (text.isEmpty() || text.size() > SshKeys::MaxKeyBytes) return false;
    qsizetype first = 0, last = text.size();
    const auto whitespace = [](char value) { return value == ' ' || value == '\t' || value == '\r' || value == '\n'; };
    while (first < last && whitespace(text[first])) ++first;
    while (last > first && whitespace(text[last - 1])) --last;
    const QByteArrayView begin("-----BEGIN OPENSSH PRIVATE KEY-----"), end("-----END OPENSSH PRIVATE KEY-----");
    const QByteArrayView trimmed(text.constData() + first, last - first);
    if (!trimmed.startsWith(begin) || !trimmed.endsWith(end)
        || trimmed.size() < begin.size() + end.size()) return false;
    const auto body = trimmed.sliced(begin.size(), trimmed.size() - begin.size() - end.size());
    QByteArray encoded;
    Erase eraseEncoded{encoded};
    encoded.reserve(body.size());
    for (const char ch : body) if (ch != '\n' && ch != '\r') encoded.append(ch);
    auto decoded = QByteArray::fromBase64Encoding(encoded, QByteArray::AbortOnBase64DecodingErrors);
    Erase eraseDecoded{decoded.decoded};
    if (!decoded) return false;
    envelope.bytes.swap(decoded.decoded);
    const QByteArrayView magic("openssh-key-v1\0", 15);
    if (!QByteArrayView(envelope.bytes).startsWith(magic)) return false;
    Reader reader{QByteArrayView(envelope.bytes).sliced(magic.size())};
    quint32 count = 0;
    return reader.field(envelope.cipher) && !envelope.cipher.isEmpty()
        && reader.field(envelope.kdf) && !envelope.kdf.isEmpty() && reader.field(envelope.options)
        && reader.number(count) && count == 1 && reader.field(envelope.publicBlob)
        && reader.field(envelope.payload) && !envelope.payload.isEmpty() && reader.done();
}
struct Cipher {
    const EVP_CIPHER *(*algorithm)();
    int keyBytes;
    int ivBytes;
    int blockBytes;
};
Cipher cipherFor(QByteArrayView name) {
    if (name == "aes128-ctr") return {EVP_aes_128_ctr, 16, 16, 16};
    if (name == "aes192-ctr") return {EVP_aes_192_ctr, 24, 16, 16};
    if (name == "aes256-ctr") return {EVP_aes_256_ctr, 32, 16, 16};
    if (name == "aes128-cbc") return {EVP_aes_128_cbc, 16, 16, 16};
    if (name == "aes192-cbc") return {EVP_aes_192_cbc, 24, 16, 16};
    if (name == "aes256-cbc") return {EVP_aes_256_cbc, 32, 16, 16};
    if (name == "3des-cbc") return {EVP_des_ede3_cbc, 24, 8, 8};
    return {};
}
bool decrypt(const Envelope &envelope, const QByteArray &passphrase, QByteArray &output, int &block, QString *error) {
    const auto cipher = cipherFor(envelope.cipher);
    if (!cipher.algorithm || envelope.kdf != "bcrypt")
        return fail(error, "This SSH private key encryption format is not supported.");
    QByteArrayView salt;
    quint32 rounds = 0;
    Reader options{envelope.options};
    if (!options.field(salt) || salt.isEmpty() || !options.number(rounds) || !options.done()
        || salt.size() > 1024 || !rounds || rounds > 256)
        return fail(error, "The SSH key encryption settings exceed the supported limits.");
    block = cipher.blockBytes;
    if (envelope.payload.size() % block)
        return fail(error, "Invalid or unsupported SSH private key.");
    if (passphrase.isEmpty()) return fail(error, "Enter the passphrase for this SSH private key.");
    QByteArray material(cipher.keyBytes + cipher.ivBytes, '\0');
    Erase eraseMaterial{material};
    if (bcrypt_pbkdf(passphrase.constData(), size_t(passphrase.size()),
            reinterpret_cast<const uint8_t *>(salt.data()), size_t(salt.size()),
            reinterpret_cast<uint8_t *>(material.data()), size_t(material.size()), rounds) != 0)
        return fail(error, "Could not unlock the SSH private key.");
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    output.resize(envelope.payload.size() + block);
    int length = 0, finalLength = 0;
    if (!context || EVP_DecryptInit_ex(context.get(), cipher.algorithm(), nullptr,
            reinterpret_cast<const unsigned char *>(material.constData()),
            reinterpret_cast<const unsigned char *>(material.constData() + cipher.keyBytes)) != 1
        || EVP_CIPHER_CTX_set_padding(context.get(), 0) != 1
        || EVP_DecryptUpdate(context.get(), reinterpret_cast<unsigned char *>(output.data()), &length,
            reinterpret_cast<const unsigned char *>(envelope.payload.data()), int(envelope.payload.size())) != 1
        || EVP_DecryptFinal_ex(context.get(), reinterpret_cast<unsigned char *>(output.data()) + length, &finalLength) != 1
        || length + finalLength != envelope.payload.size())
        return fail(error, "Could not unlock the SSH private key.");
    output.resize(length + finalLength);
    return true;
}
bool ed25519Matches(QByteArrayView seed, QByteArrayView publicKey) {
    if (seed.size() != 32 || publicKey.size() != 32) return false;
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
        reinterpret_cast<const unsigned char *>(seed.data()), size_t(seed.size())), EVP_PKEY_free);
    std::array<unsigned char, 32> derived{};
    size_t length = derived.size();
    return key && EVP_PKEY_get_raw_public_key(key.get(), derived.data(), &length) == 1
        && length == derived.size() && CRYPTO_memcmp(derived.data(), publicKey.data(), derived.size()) == 0;
}
using BigNumber = std::unique_ptr<BIGNUM, decltype(&BN_clear_free)>;
BigNumber privateInteger(QByteArrayView bytes, qsizetype maximumSize) {
    BigNumber value(nullptr, BN_clear_free);
    if (!SshKeyFormat::positiveMpint(bytes, maximumSize)) return value;
    value.reset(BN_secure_new());
    if (!value || !BN_bin2bn(reinterpret_cast<const unsigned char *>(bytes.data()), int(bytes.size()), value.get())) value.reset();
    else BN_set_flags(value.get(), BN_FLG_CONSTTIME);
    return value;
}
bool rsaMatches(Reader &reader, Reader &pubReader, bool checkPrimes) {
    QByteArrayView exponent, modulus, innerModulus, innerExponent, secret, coefficient, firstPrime, secondPrime;
    if (!pubReader.field(exponent) || !pubReader.field(modulus)) return false;
    const int bits = SshKeyFormat::rsaBits(exponent, modulus);
    if (!SshKeyFormat::supportedRsaBits(bits) || !reader.field(innerModulus) || !same(innerModulus, modulus)
        || !reader.field(innerExponent) || !same(innerExponent, exponent)
        || !reader.field(secret) || !reader.field(coefficient) || !reader.field(firstPrime) || !reader.field(secondPrime)) return false;
    const int primeBits = bits / 2;
    const auto n = privateInteger(modulus, bits / 8 + 1), e = privateInteger(exponent, 16);
    const auto d = privateInteger(secret, bits / 8 + 1);
    const auto inverse = privateInteger(coefficient, primeBits / 8 + 1);
    const auto p = privateInteger(firstPrime, primeBits / 8 + 1), q = privateInteger(secondPrime, primeBits / 8 + 1);
    if (!n || !e || !d || !inverse || !p || !q || BN_cmp(d.get(), n.get()) >= 0
        || BN_num_bits(p.get()) != primeBits || BN_num_bits(q.get()) != primeBits
        || !BN_is_odd(p.get()) || !BN_is_odd(q.get()) || BN_cmp(p.get(), q.get()) == 0
        || BN_cmp(inverse.get(), p.get()) >= 0) return false;
    const std::unique_ptr<BN_CTX, decltype(&BN_CTX_free)> context(BN_CTX_secure_new(), BN_CTX_free);
    const BigNumber result(BN_secure_new(), BN_clear_free);
    if (!context || !result || !BN_mul(result.get(), p.get(), q.get(), context.get()) || BN_cmp(result.get(), n.get()) != 0
        || !BN_mod_mul(result.get(), q.get(), inverse.get(), p.get(), context.get()) || !BN_is_one(result.get())) return false;
    if (checkPrimes && (BN_check_prime(p.get(), context.get(), nullptr) != 1 || BN_check_prime(q.get(), context.get(), nullptr) != 1))
        return false;
    return BN_sub_word(p.get(), 1) && BN_sub_word(q.get(), 1)
        && BN_mod_mul(result.get(), e.get(), d.get(), p.get(), context.get()) && BN_is_one(result.get())
        && BN_mod_mul(result.get(), e.get(), d.get(), q.get(), context.get()) && BN_is_one(result.get());
}
bool ecdsaMatches(Reader &reader, Reader &pubReader, const SshKeyFormat::EcdsaCurve &curve) {
    QByteArrayView name, innerName, point, innerPoint, secret;
    if (!pubReader.field(name) || name != curve.name || !reader.field(innerName) || !same(innerName, name)
        || !pubReader.field(point) || point.size() != 1 + 2 * ((curve.bits + 7) / 8) || point.front() != '\x04'
        || !reader.field(innerPoint) || !same(innerPoint, point) || !reader.field(secret)) return false;
    const auto scalar = privateInteger(secret, curve.bits / 8 + 1);
    const std::unique_ptr<EC_GROUP, decltype(&EC_GROUP_free)> group(EC_GROUP_new_by_curve_name(curve.nid), EC_GROUP_free);
    if (!scalar || !group || BN_cmp(scalar.get(), EC_GROUP_get0_order(group.get())) >= 0) return false;
    const std::unique_ptr<EC_POINT, decltype(&EC_POINT_free)> derived(EC_POINT_new(group.get()), EC_POINT_free);
    const std::unique_ptr<BN_CTX, decltype(&BN_CTX_free)> context(BN_CTX_secure_new(), BN_CTX_free);
    std::array<unsigned char, 133> encoded{};
    return derived && context && EC_POINT_mul(group.get(), derived.get(), scalar.get(), nullptr, nullptr, context.get()) == 1
        && EC_POINT_point2oct(group.get(), derived.get(), POINT_CONVERSION_UNCOMPRESSED, encoded.data(), encoded.size(), context.get()) == size_t(point.size())
        && CRYPTO_memcmp(encoded.data(), point.data(), size_t(point.size())) == 0;
}
bool privateFieldsMatch(Reader &reader, Reader &pubReader, QByteArrayView type, bool checkRsaPrimes) {
    if (type == "ssh-rsa") return rsaMatches(reader, pubReader, checkRsaPrimes);
    if (const auto *curve = SshKeyFormat::ecdsaCurve(type)) return ecdsaMatches(reader, pubReader, *curve);
    QByteArrayView publicKey, innerPublic, application, innerApplication, secret, reserved;
    if (!reader.field(innerPublic) || !pubReader.field(publicKey) || !same(innerPublic, publicKey)) return false;
    if (type == "ssh-ed25519") {
        if (!reader.field(secret) || secret.size() != 64 || !same(secret.last(32), publicKey)
            || !ed25519Matches(secret.first(32), publicKey)) return false;
    } else if (type == "ssh-mldsa44-ed25519" || type == "ssh-mldsa44-ed25519@openssh.com") {
        if (publicKey.size() != 1344 || !reader.field(secret) || secret.size() != 64) return false;
        std::array<unsigned char, 1312> derived{};
        if (nito_mldsa44_public(derived.data(), reinterpret_cast<const unsigned char *>(secret.data())) != 0
            || CRYPTO_memcmp(derived.data(), publicKey.data(), derived.size()) != 0
            || !ed25519Matches(secret.last(32), publicKey.last(32))) return false;
    } else if (type == "sk-ssh-ed25519@openssh.com") {
        quint8 flags = 0;
        if (publicKey.size() != 32 || !reader.field(innerApplication) || !pubReader.field(application)
            || !same(innerApplication, application) || application.isEmpty() || application.size() > 1024
            || application.contains('\0') || !reader.byte(flags) || (flags & ~quint8(0x25))
            || !reader.field(secret) || secret.isEmpty() || secret.size() > 65536
            || !reader.field(reserved) || !reserved.isEmpty()) return false;
    } else return false;
    return true;
}
bool payloadMatches(QByteArrayView payload, QByteArrayView publicBlob, int block, qsizetype *paddingOffset = nullptr,
                    bool checkRsaPrimes = false) {
    if (payload.isEmpty() || payload.size() % block) return false;
    Reader reader{payload}, pubReader{publicBlob};
    quint32 first = 0, second = 0;
    QByteArrayView type, publicType, comment;
    if (!reader.number(first) || !reader.number(second) || first != second
        || !reader.field(type) || !pubReader.field(publicType) || !same(type, publicType)
        || !privateFieldsMatch(reader, pubReader, type, checkRsaPrimes)) return false;
    if (!pubReader.done() || !reader.field(comment) || comment.contains('\0')
        || payload.size() - reader.position > block) return false;
    const auto padding = reader.position;
    quint8 expected = 1, actual = 0;
    while (!reader.done()) if (!reader.byte(actual) || actual != expected++) return false;
    if (paddingOffset) *paddingOffset = padding;
    return true;
}
}

bool SshKeyValidation::encryptedPrivate(const QByteArray &privateKey) {
    Envelope envelope;
    return parse(privateKey, envelope) && envelope.cipher != "none";
}
bool SshKeyValidation::plaintextMatches(const QByteArray &payload, const QByteArray &publicBlob) {
    return payloadMatches(payload,publicBlob,8);
}

QByteArray SshKeyValidation::protectTemporary(const QByteArray &privateKey, const QByteArray &passphrase, QString *error) try {
    if (error) error->clear();
    Envelope envelope;
    if (!parse(privateKey,envelope)) { fail(error,"Invalid or unsupported SSH private key."); return {}; }
    if (envelope.cipher != "none") {
        const auto cipher = cipherFor(envelope.cipher);
        QByteArrayView salt; quint32 rounds = 0; Reader options{envelope.options};
        if (!cipher.algorithm || envelope.kdf != "bcrypt" || !options.field(salt) || salt.isEmpty()
            || !options.number(rounds) || !rounds || rounds > (1U << 20) || !options.done()
            || envelope.payload.size() % cipher.blockBytes) {
            fail(error,"This SSH private key encryption format is not supported."); return {};
        }
        return privateKey;
    }
    qsizetype paddingOffset = 0;
    if (envelope.kdf != "none" || !envelope.options.isEmpty()
        || !payloadMatches(envelope.payload,envelope.publicBlob,8,&paddingOffset)) {
        fail(error,"Invalid or unsupported SSH private key."); return {};
    }
    if (passphrase.isEmpty() || passphrase.size() > 1024 || passphrase.contains('\0')) {
        fail(error,"Invalid SSH private key passphrase."); return {};
    }
    QByteArray payload; Erase erasePayload{payload};
    payload.reserve(paddingOffset + 16);
    payload.append(envelope.payload.data(),paddingOffset);
    const int padding = 16 - int(payload.size() % 16);
    for (int index = 1; index <= padding; ++index) payload.append(char(index));
    QByteArray salt(16,Qt::Uninitialized);
    SecureMemory::LockedBytes material(48);
    if (RAND_bytes(reinterpret_cast<unsigned char *>(salt.data()),int(salt.size())) != 1
        || bcrypt_pbkdf(passphrase.constData(),size_t(passphrase.size()),
            reinterpret_cast<const uint8_t *>(salt.constData()),size_t(salt.size()),material.data(),material.size(),32) != 0) {
        fail(error,"SSH key encryption verification failed."); return {};
    }
    using Context = std::unique_ptr<EVP_CIPHER_CTX,decltype(&EVP_CIPHER_CTX_free)>;
    Context encrypt(EVP_CIPHER_CTX_new(),EVP_CIPHER_CTX_free), verify(EVP_CIPHER_CTX_new(),EVP_CIPHER_CTX_free);
    QByteArray encrypted(payload.size()+16,Qt::Uninitialized), verified(payload.size()+16,Qt::Uninitialized);
    Erase eraseVerified{verified};
    int written = 0, last = 0, checked = 0, final = 0;
    if (!encrypt || !verify
        || EVP_EncryptInit_ex(encrypt.get(),EVP_aes_256_ctr(),nullptr,material.data(),material.data()+32) != 1
        || EVP_EncryptUpdate(encrypt.get(),reinterpret_cast<unsigned char *>(encrypted.data()),&written,
            reinterpret_cast<const unsigned char *>(payload.constData()),int(payload.size())) != 1
        || EVP_EncryptFinal_ex(encrypt.get(),reinterpret_cast<unsigned char *>(encrypted.data())+written,&last) != 1
        || written + last != payload.size()
        || EVP_DecryptInit_ex(verify.get(),EVP_aes_256_ctr(),nullptr,material.data(),material.data()+32) != 1
        || EVP_DecryptUpdate(verify.get(),reinterpret_cast<unsigned char *>(verified.data()),&checked,
            reinterpret_cast<const unsigned char *>(encrypted.constData()),written+last) != 1
        || EVP_DecryptFinal_ex(verify.get(),reinterpret_cast<unsigned char *>(verified.data())+checked,&final) != 1
        || checked + final != payload.size()
        || CRYPTO_memcmp(verified.constData(),payload.constData(),size_t(payload.size())) != 0) {
        fail(error,"SSH key encryption verification failed."); return {};
    }
    encrypted.resize(written+last);
    const auto appendNumber = [](QByteArray &target,quint32 value) {
        const auto offset = target.size(); target.resize(offset+4); qToBigEndian(value,target.data()+offset);
    };
    const auto appendField = [&](QByteArray &target,QByteArrayView value) {
        appendNumber(target,quint32(value.size())); target.append(value.data(),value.size());
    };
    QByteArray options; appendField(options,salt); appendNumber(options,32);
    QByteArray binary("openssh-key-v1\0",15);
    appendField(binary,QByteArrayView("aes256-ctr")); appendField(binary,QByteArrayView("bcrypt")); appendField(binary,options);
    appendNumber(binary,1); appendField(binary,envelope.publicBlob); appendField(binary,encrypted);
    const auto encoded = binary.toBase64();
    QByteArray output("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    output.reserve(output.size()+encoded.size()+(encoded.size()+69)/70+40);
    for (qsizetype offset = 0; offset < encoded.size(); offset += 70) {
        output.append(encoded.constData()+offset,qMin<qsizetype>(70,encoded.size()-offset)); output.append('\n');
    }
    output.append("-----END OPENSSH PRIVATE KEY-----\n");
    return output;
} catch (const SecureMemory::LockError &) {
    if (error) *error = I18n::text("Could not access protected Nito data.");
    return {};
}

bool SshKeyValidation::verify(const SshKey &key, const QByteArray &privatePassphrase, QString *error, bool archive) {
    if (error) error->clear();
    if (privatePassphrase.size() > 4096 || privatePassphrase.contains('\0'))
        return fail(error, "Invalid SSH private key passphrase.");
    if (key.privateKey.isEmpty()) return fail(error, "Select both a public key and a private key.");
    if (!SshKeys::validate(key, error, archive)) return false;
    Envelope envelope;
    if (!parse(key.privateKey, envelope) || !same(envelope.publicBlob, SshKeyFormat::publicBlob(key.publicKey)))
        return fail(error, "Invalid or unsupported SSH private key.");
    QByteArray decrypted;
    Erase eraseDecrypted{decrypted};
    QByteArrayView payload = envelope.payload;
    int block = 8;
    const bool encrypted = envelope.cipher != "none";
    if (encrypted) {
        if (!decrypt(envelope, privatePassphrase, decrypted, block, error)) return false;
        payload = decrypted;
    } else if (envelope.kdf != "none" || !envelope.options.isEmpty()) {
        return fail(error, "Invalid or unsupported SSH private key.");
    }
    if (!payloadMatches(payload, envelope.publicBlob, block, nullptr, true))
        return fail(error, encrypted ? "The SSH key passphrase is incorrect, or the private key is damaged."
            : "The private key does not match its SSH public key.");
    return true;
}
