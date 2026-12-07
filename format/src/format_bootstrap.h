#pragma once
#include "file_format5.h"

namespace FormatBootstrap {
enum class Type : std::uint16_t { Password = 1, Fido = 2 };
struct Method {
    Type type = Type::Password;
    FileFormat5::Digest id{}, wrappingSalt{};
    std::array<FileFormat5::Byte, 12> wrappingNonce{};
    std::string label;
    FileFormat5::Bytes credential, publicKey, prfSalt, wrapped;
};
struct Protection {
    FileFormat5::Digest id{};
    std::vector<Method> methods;
};
bool valid(const Protection &);
bool encode(const Protection &, FileFormat5::Bytes &);
bool decode(FileFormat5::View, Protection &);
bool wrap(const FileFormat5::Digest &vault, Method &, FileFormat5::View input,
          FileFormat5::View master, const FormatCrypto::Cancel &cancel = {});
bool unwrap(const FileFormat5::Digest &vault, const Method &, FileFormat5::View input,
            SecureMemory::LockedBytes &master, const FormatCrypto::Cancel &cancel = {});
}
