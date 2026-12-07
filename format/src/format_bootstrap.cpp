#include "format_bootstrap.h"
#include <QByteArray>
#include <QString>
#include <QList>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <algorithm>
#include <cstring>
#include <set>

namespace {
using namespace FileFormat5;
struct ByteLess {
    bool operator()(const Bytes &left, const Bytes &right) const {
        const auto size = std::min(left.size(), right.size());
        for (std::size_t index = 0; index < size; ++index)
            if (left[index] != right[index]) return left[index] < right[index];
        return left.size() < right.size();
    }
};
constexpr std::size_t Prefix = 168, BootstrapPrefix = 64;
static_assert(Prefix == 168 && BootstrapPrefix == 64);
void put(Mutable bytes, std::size_t offset, std::uint64_t value, std::size_t count) {
    for (std::size_t i = 0; i < count; ++i) { bytes[offset + count - 1 - i] = Byte(value); value >>= 8; }
}
std::uint64_t get(View bytes, std::size_t offset, std::size_t count) {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < count; ++i) value = (value << 8) | bytes[offset + i];
    return value;
}
View view(std::string_view text) { return {reinterpret_cast<const Byte *>(text.data()), text.size()}; }
void append(Bytes &bytes, View value) { bytes.insert(bytes.end(), value.begin(), value.end()); }
bool point(View publicKey) {
    if (publicKey.size() != 64) return false;
    std::array<Byte, 65> encoded{}; encoded[0] = 4;
    std::copy(publicKey.begin(), publicKey.end(), encoded.begin() + 1);
    using Context = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
    using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    Context context(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr), EVP_PKEY_CTX_free);
    if (!context || EVP_PKEY_fromdata_init(context.get()) != 1) return false;
    char group[] = "prime256v1";
    OSSL_PARAM parameters[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, encoded.data(), encoded.size()),
        OSSL_PARAM_construct_end()
    };
    EVP_PKEY *raw = nullptr;
    const auto loaded = EVP_PKEY_fromdata(context.get(), &raw, EVP_PKEY_PUBLIC_KEY, parameters);
    Key key(raw, EVP_PKEY_free);
    if (loaded != 1) return false;
    Context verify(EVP_PKEY_CTX_new(key.get(), nullptr), EVP_PKEY_CTX_free);
    return verify && EVP_PKEY_public_check(verify.get()) == 1;
}
bool shape(const FormatBootstrap::Method &method, bool wrapped) {
    const auto text = QString::fromUtf8(method.label.data(), qsizetype(method.label.size()));
    if (method.label.size() > 320 || !FileFormat5::validText(method.label) || text != text.trimmed()
        || text.toUcs4().size() > 80 || (wrapped && method.wrapped.size() != 48)) return false;
    if (method.type == FormatBootstrap::Type::Password)
        return method.credential.empty() && method.publicKey.empty() && method.prfSalt.empty();
    return method.type == FormatBootstrap::Type::Fido && !method.credential.empty() && method.credential.size() <= 65536
        && method.prfSalt.size() == 32 && point(method.publicKey);
}
Bytes encoded(const FormatBootstrap::Method &method) {
    const auto length = Prefix + method.label.size() + method.credential.size() + method.publicKey.size() + method.prfSalt.size();
    Bytes bytes(Prefix, 0); put(bytes, 0, length, 4); put(bytes, 4, std::uint16_t(method.type), 2);
    std::copy(method.id.begin(), method.id.end(), bytes.begin() + 8);
    put(bytes, 40, method.label.size(), 2); put(bytes, 44, method.credential.size(), 4);
    put(bytes, 48, method.publicKey.size(), 4); put(bytes, 52, method.prfSalt.size(), 4);
    put(bytes, 56, 131072, 4); put(bytes, 60, 3, 4); put(bytes, 64, 4, 4); put(bytes, 68, 1, 4); put(bytes, 72, 0x13, 4);
    std::copy(method.wrappingSalt.begin(), method.wrappingSalt.end(), bytes.begin() + 76);
    std::copy(method.wrappingNonce.begin(), method.wrappingNonce.end(), bytes.begin() + 108);
    if (method.wrapped.size() == 48) std::copy(method.wrapped.begin(), method.wrapped.end(), bytes.begin() + 120);
    append(bytes, view(method.label)); append(bytes, method.credential); append(bytes, method.publicKey); append(bytes, method.prfSalt);
    return bytes;
}
Bytes aad(const Digest &vault, const FormatBootstrap::Method &method) {
    const auto raw = encoded(method);
    constexpr char domain[] = "Nito/v5/wrapped-key";
    Bytes bytes(reinterpret_cast<const Byte *>(domain), reinterpret_cast<const Byte *>(domain) + sizeof(domain));
    append(bytes, vault); append(bytes, View(raw).first(120)); append(bytes, View(raw).subspan(Prefix)); return bytes;
}
bool wrappingKey(const Digest &vault, const FormatBootstrap::Method &method, View input,
                 SecureMemory::LockedBytes &key, const FormatCrypto::Cancel &cancel) {
    SecureMemory::LockedBytes material, argonKey(32);
    if (method.type == FormatBootstrap::Type::Password) {
        if (input.empty() || input.size() > 1024) return false;
        material.assign(input.begin(), input.end());
    } else {
        if (input.size() != 32) return false;
        constexpr char domain[] = "Nito/v5/fido-input";
        Bytes info(reinterpret_cast<const Byte *>(domain), reinterpret_cast<const Byte *>(domain) + sizeof(domain));
        append(info, vault); append(info, method.id); material.resize(32);
        if (!FormatCrypto::hkdf(input, method.prfSalt, info, material)) return false;
    }
    if (!FormatCrypto::argon(material, method.wrappingSalt, argonKey, cancel)) return false;
    constexpr char domain[] = "Nito/v5/wrap";
    Bytes info(reinterpret_cast<const Byte *>(domain), reinterpret_cast<const Byte *>(domain) + sizeof(domain));
    append(info, vault); append(info, method.id);
    info.push_back(0); info.push_back(Byte(method.type)); key.resize(32);
    return FormatCrypto::hkdf(argonKey, method.wrappingSalt, info, key);
}
}
bool FormatBootstrap::valid(const Protection &value) {
    if (value.methods.empty() || value.methods.size() > 16) return false;
    std::set<Digest> ids; std::set<std::string> labels;
    std::set<Bytes, ByteLess> credentials;
    std::size_t size = BootstrapPrefix;
    for (const auto &method : value.methods) {
        if (!shape(method, true) || !ids.insert(method.id).second) return false;
        const auto label = QString::fromUtf8(method.label.data(), qsizetype(method.label.size())).toCaseFolded().normalized(QString::NormalizationForm_C).toUtf8();
        if (!labels.insert(std::string(label.constData(), std::size_t(label.size()))).second) return false;
        if (method.type == Type::Fido && !credentials.insert(method.credential).second) return false;
        size += Prefix + method.label.size() + method.credential.size() + method.publicKey.size() + method.prfSalt.size();
        if (size > MaximumBootstrap) return false;
    }
    return true;
}
bool FormatBootstrap::encode(const Protection &value, Bytes &result) {
    Bytes old; old.swap(result);
    if (!valid(value)) return false;
    Bytes bytes(BootstrapPrefix, 0); std::memcpy(bytes.data(), "NITOACC5", 8);
    put(bytes, 8, 5, 2); put(bytes, 10, value.methods.size(), 2);
    std::copy(value.id.begin(), value.id.end(), bytes.begin() + 16);
    for (const auto &method : value.methods) { const auto raw = encoded(method); append(bytes, raw); }
    put(bytes, 12, bytes.size(), 4); result.swap(bytes); return true;
}
bool FormatBootstrap::decode(View bytes, Protection &value) {
    if (bytes.size() < BootstrapPrefix || bytes.size() > MaximumBootstrap || std::memcmp(bytes.data(), "NITOACC5", 8)
        || get(bytes, 8, 2) != 5 || get(bytes, 12, 4) != bytes.size()) return false;
    const auto count = get(bytes, 10, 2);
    if (!count || count > 16 || std::any_of(bytes.begin() + 48, bytes.begin() + 64, [](Byte b) { return b != 0; })) return false;
    Protection decoded; std::copy_n(bytes.begin() + 16, 32, decoded.id.begin());
    std::size_t offset = BootstrapPrefix;
    for (std::size_t i = 0; i < count; ++i) {
        if (offset > bytes.size() || bytes.size() - offset < Prefix) return false;
        const auto raw = bytes.subspan(offset);
        const auto length = get(raw, 0, 4), label = get(raw, 40, 2), credential = get(raw, 44, 4), pub = get(raw, 48, 4), salt = get(raw, 52, 4);
        if (!label || label > 320 || credential > 65536 || pub > 64 || salt > 32
            || length != Prefix + label + credential + pub + salt || length > raw.size()
            || get(raw, 6, 2) || get(raw, 42, 2) || get(raw, 56, 4) != 131072 || get(raw, 60, 4) != 3
            || get(raw, 64, 4) != 4 || get(raw, 68, 4) != 1 || get(raw, 72, 4) != 0x13) return false;
        Method method; method.type = Type(get(raw, 4, 2));
        std::copy_n(raw.begin() + 8, 32, method.id.begin()); std::copy_n(raw.begin() + 76, 32, method.wrappingSalt.begin());
        std::copy_n(raw.begin() + 108, 12, method.wrappingNonce.begin()); method.wrapped.assign(raw.begin() + 120, raw.begin() + 168);
        std::size_t position = Prefix;
        method.label.assign(reinterpret_cast<const char *>(raw.data() + position), std::size_t(label)); position += label;
        method.credential.assign(raw.begin() + position, raw.begin() + position + credential); position += credential;
        method.publicKey.assign(raw.begin() + position, raw.begin() + position + pub); position += pub;
        method.prfSalt.assign(raw.begin() + position, raw.begin() + position + salt);
        decoded.methods.push_back(std::move(method)); offset += length;
    }
    if (offset != bytes.size() || !valid(decoded)) return false;
    value = std::move(decoded); return true;
}
bool FormatBootstrap::wrap(const Digest &vault, Method &method, View input, View master, const FormatCrypto::Cancel &cancel) {
    if (!shape(method, false) || master.size() != 32 || (method.type == Type::Password && !FileFormat5::validPassword(input))) return false;
    auto candidate = method;
    if (!FormatCrypto::random(candidate.wrappingSalt) || !FormatCrypto::random(candidate.wrappingNonce)) return false;
    SecureMemory::LockedBytes key; if (!wrappingKey(vault, candidate, input, key, cancel)) return false;
    const auto associated = aad(vault, candidate);
    if (!FormatCrypto::encrypt(key, candidate.wrappingNonce, associated, master, candidate.wrapped)) return false;
    method = std::move(candidate); return true;
}
bool FormatBootstrap::unwrap(const Digest &vault, const Method &method, View input, SecureMemory::LockedBytes &master,
                             const FormatCrypto::Cancel &cancel) {
    SecureMemory::LockedBytes old; old.swap(master);
    if (!shape(method, true)) return false;
    SecureMemory::LockedBytes key; if (!wrappingKey(vault, method, input, key, cancel)) return false;
    Bytes plain; const auto associated = aad(vault, method);
    if (!FormatCrypto::decrypt(key, method.wrappingNonce, associated, method.wrapped, plain) || plain.size() != 32 || (cancel && cancel())) return false;
    master.assign(plain.begin(), plain.end()); return true;
}
