#include "file_format5.h"
#include <QByteArray>
#include <QChar>
#include <QString>
#include <QList>
#include "format_private.h"
#include "format_bootstrap.h"
#include "unicode_scalar.h"
#include <algorithm>

bool FileFormat5::known(Purpose value) {
    switch (value) {
    case Purpose::Backup: case Purpose::SshKey: case Purpose::Certificate: case Purpose::StoredKey:
    case Purpose::Network: case Purpose::WrappedKey: case Purpose::Contacts: case Purpose::LocalData:
    case Purpose::EditorDraft: case Purpose::Passwords: return true;
    }
    return false;
}
bool FileFormat5::permitted(Purpose purpose, Mode mode, RecordType type) {
    if (!known(purpose)) return false;
    if ((purpose == Purpose::LocalData || purpose == Purpose::EditorDraft) ? mode != Mode::Vault : mode != Mode::Password) return false;
    switch (purpose) {
    case Purpose::Passwords: return type == RecordType::Secret;
    case Purpose::Backup: return (type >= RecordType::Profiles && type <= RecordType::TrustedServer) || type == RecordType::Script;
    case Purpose::SshKey: return type == RecordType::SshKey;
    case Purpose::Certificate: return type == RecordType::Certificate;
    case Purpose::StoredKey: case Purpose::Network: case Purpose::WrappedKey: return type == RecordType::Secret;
    case Purpose::Contacts: return type == RecordType::GpgKey || type == RecordType::Contacts;
    case Purpose::LocalData: return type >= RecordType::Profiles && type <= RecordType::Application;
    case Purpose::EditorDraft: return type == RecordType::EditorDraft;
    }
    return false;
}
bool FileFormat5::validText(std::string_view value, bool empty) {
    if (value.empty()) return empty;
    if (value.size() > 320) return false;
    const auto text = QString::fromUtf8(value.data(), qsizetype(value.size()));
    if (text.toUtf8() != QByteArray::fromRawData(value.data(), qsizetype(value.size())) || text != text.normalized(QString::NormalizationForm_C)) return false;
    for (const auto scalar : text.toUcs4()) {
        const auto category = QChar::category(scalar);
        if (UnicodeScalar::hidden(scalar) || category == QChar::Other_Control || category == QChar::Other_Format
            || category == QChar::Separator_Line || category == QChar::Separator_Paragraph) return false;
    }
    return true;
}
bool FileFormat5::validPassword(View password) {
    if (password.size() > 1024) return false;
    std::size_t characters = 0, position = 0;
    while (position < password.size()) {
        const auto first = password[position++]; std::uint32_t value = first, minimum = 0;
        int remaining = 0;
        if (first < 0x80) {}
        else if ((first & 0xe0) == 0xc0) { value = first & 0x1f; minimum = 0x80; remaining = 1; }
        else if ((first & 0xf0) == 0xe0) { value = first & 0x0f; minimum = 0x800; remaining = 2; }
        else if ((first & 0xf8) == 0xf0) { value = first & 0x07; minimum = 0x10000; remaining = 3; }
        else return false;
        while (remaining--) {
            if (position == password.size()) return false;
            const auto next = password[position++]; if ((next & 0xc0) != 0x80) return false;
            value = (value << 6) | (next & 0x3f);
        }
        if (value < minimum || value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff)) return false;
        ++characters;
    }
    return characters >= 1;
}
bool FileFormat5::inspect(const Source &source,PublicInfo &result,Error &error,const Control &control) try {
    error=Error::None;result={};bool newer=false;Detail::RecoveryReader reader(source);auto candidates=Detail::roots(reader,control,false,newer);
    if(candidates.empty()){error=newer?Error::UnsupportedVersion:Error::Invalid;return false;}
    for(auto &candidate:candidates)candidate.copies=std::uint32_t(std::count_if(candidates.begin(),candidates.end(),[&](const auto &other){return FormatCrypto::equal(candidate.root.descriptor,other.root.descriptor);}));
    std::stable_sort(candidates.begin(),candidates.end(),[](const auto &a,const auto &b){return a.copies>b.copies;});
    bool limited=false;
    for(auto &candidate:candidates) {
        if(source.size>Detail::maxFile(candidate.root.metadata.purpose)){limited=true;continue;}
        bool repaired=candidate.repaired;
        if(!Detail::decodeBootstrap(reader,candidate.root,repaired,control))continue;
        result=std::move(candidate.root.publicInfo);result.repaired=repaired || candidate.copies<3;
        result.truncated=source.size<result.fileSize;Detail::unchanged(source);return true;
    }
    error=limited?Error::Limit:Error::HeaderDamaged;return false;
} catch(const Detail::Failure &failure){error=failure.error;return false;}
  catch(const std::bad_alloc &){error=Error::Limit;return false;}
bool FileFormat5::authenticate(const PublicInfo &info,View vaultKey,Metadata &metadata,Error &error) try {
    error=Error::None;Detail::Root root;
    Detail::require(info.mode==Mode::Vault && vaultKey.size()==32 && Detail::publicRoot(info.descriptor,root));
    Digest hash{};Detail::require(FormatCrypto::sha3(info.bootstrap,hash),Error::Crypto);
    Detail::require(FormatCrypto::equal(hash,View(root.descriptor).subspan(282,32)));
    FormatBootstrap::Protection protection;
    Detail::require(FormatBootstrap::decode(info.bootstrap,protection) && FormatCrypto::equal(protection.id,root.metadata.vault));
    Detail::KeySet keys;Detail::require(Detail::keys(vaultKey,root,keys),Error::Crypto);
    if(!Detail::unlock(root,keys)){error=root.headerAuthenticated?Error::HeaderDamaged:Error::WrongPassword;return false;}
    root.metadata.bootstrap=info.bootstrap;metadata=std::move(root.metadata);return true;
} catch(const Detail::Failure &failure){error=failure.error;return false;}
  catch(const std::bad_alloc &){error=Error::Limit;return false;}
