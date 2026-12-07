#pragma once
#include "secure_memory.h"
#include <span>
#include <optional>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace ArchiveCrypto {
enum class Purpose : std::uint8_t { Backup = 1, SshKey = 2, Https = 3, StoredKey = 4, Network = 6, ProfileDatabase = 7, TrustedContacts = 8 };
using Bytes = SecureMemory::Bytes;
inline constexpr std::size_t MaxPayloadSize = 16 * 1024 * 1024;
inline constexpr std::size_t MaxCreatorVersionSize = 32;
inline constexpr std::size_t MaxOverhead = 201326592 - MaxPayloadSize;
std::optional<Purpose> purpose(std::span<const unsigned char> bytes);
bool isEncrypted(std::span<const unsigned char> bytes);
std::string creatorVersion(std::span<const unsigned char> bytes);
bool validExportPassword(std::string_view password);
bool encrypt(std::span<const unsigned char> plaintext, std::string_view password, Bytes &result, std::string &error, Purpose purpose = Purpose::Backup);
bool decrypt(std::span<const unsigned char> archive, std::string_view password, Bytes &result, std::string &error);
}
