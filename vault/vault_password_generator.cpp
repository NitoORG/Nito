#include "vault_password_generator.h"
#include <openssl/rand.h>
#include <array>
#include <string_view>

bool VaultPasswordGenerator::generate(const Options &options, SecureMemory::Bytes &output) {
    if (options.length < MinimumLength || options.length > MaximumLength) return false;
    constexpr std::array<std::string_view,4> groups{
        "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789",
        R"(!"#$%&'()*+,-./:;<=>?@[\]^_`{|}~)"
    };
    const std::array enabled{options.lowercase, options.uppercase, options.digits, options.punctuation};
    constexpr std::string_view ambiguous = "0O1Il|";
    struct Symbol { unsigned char value; unsigned group; };
    std::array<Symbol,94> alphabet{};
    unsigned count = 0, required = 0;
    for (unsigned group = 0; group < groups.size(); ++group) {
        if (!enabled[group]) continue;
        required |= 1u << group;
        for (const char symbol : groups[group]) {
            if (options.avoidAmbiguous && ambiguous.find(symbol) != ambiguous.npos) continue;
            alphabet[count++] = {static_cast<unsigned char>(symbol), 1u << group};
        }
    }
    if (!count) return false;
    const unsigned cutoff = 256u - 256u % count;
    SecureMemory::Bytes entropy(128), candidate(static_cast<std::size_t>(options.length));
    size_t cursor = entropy.size();
    for (;;) {
        unsigned included = 0;
        for (auto &character : candidate) {
            unsigned sample;
            do {
                if (cursor == entropy.size()) {
                    if (RAND_priv_bytes(entropy.data(), static_cast<int>(entropy.size())) != 1) return false;
                    cursor = 0;
                }
                sample = entropy[cursor++];
            } while (sample >= cutoff);
            const auto symbol = alphabet[sample % count];
            character = symbol.value;
            included |= symbol.group;
        }
        if (included == required) {
            output.swap(candidate);
            return true;
        }
    }
}
