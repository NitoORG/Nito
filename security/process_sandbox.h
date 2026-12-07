#pragma once
#ifdef __linux__
#include <cerrno>
#include <cstdint>
#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace ProcessSandbox {
enum class Result { Applied, Unavailable, Failed };

#ifdef __linux__
namespace Detail {
struct Ruleset { std::uint64_t handledFs, handledNet, scoped; };
struct PathBeneath { std::uint64_t allowed; std::int32_t parent; } __attribute__((packed));
inline constexpr long CreateRuleset = 444, AddRule = 445, RestrictSelf = 446;
inline constexpr unsigned VersionQuery = 1U << 0, PathRule = 1;
inline constexpr std::uint64_t Execute = 1ULL << 0, WriteFile = 1ULL << 1, RemoveDir = 1ULL << 4, RemoveFile = 1ULL << 5,
    MakeChar = 1ULL << 6, MakeDir = 1ULL << 7, MakeReg = 1ULL << 8, MakeSock = 1ULL << 9, MakeFifo = 1ULL << 10,
    MakeBlock = 1ULL << 11, MakeSym = 1ULL << 12, Refer = 1ULL << 13, Truncate = 1ULL << 14;
inline constexpr std::uint64_t BindTcp = 1ULL << 0, ConnectTcp = 1ULL << 1;
inline constexpr std::uint64_t ScopeAbstractSocket = 1ULL << 0, ScopeSignal = 1ULL << 1;
}

inline Result denyChangesAndNetwork() noexcept {
    using namespace Detail;
    const long abi = ::syscall(CreateRuleset, nullptr, 0UL, VersionQuery);
    if (abi < 1) return Result::Unavailable;
    Ruleset rules{};
    rules.handledFs = Execute | WriteFile | RemoveDir | RemoveFile | MakeChar | MakeDir | MakeReg | MakeSock | MakeFifo | MakeBlock | MakeSym;
    if (abi >= 2) rules.handledFs |= Refer;
    if (abi >= 3) rules.handledFs |= Truncate;
    if (abi >= 4) rules.handledNet = BindTcp | ConnectTcp;
    if (abi >= 6) rules.scoped = ScopeAbstractSocket | ScopeSignal;
    const unsigned long size = abi >= 6 ? sizeof(Ruleset) : abi >= 4 ? 2 * sizeof(std::uint64_t) : sizeof(std::uint64_t);
    const int ruleset = int(::syscall(CreateRuleset, &rules, size, 0U));
    if (ruleset < 0) return errno == ENOSYS || errno == EOPNOTSUPP || errno == EPERM ? Result::Unavailable : Result::Failed;
    const int null = ::open("/dev/null", O_PATH | O_CLOEXEC);
    if (null >= 0) {
        PathBeneath rule{WriteFile | (abi >= 3 ? Truncate : 0), null};
        ::syscall(AddRule, ruleset, PathRule, &rule, 0U);
        ::close(null);
    }
    const bool restricted = ::prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL) == 0 && ::syscall(RestrictSelf, ruleset, 0U) == 0;
    const int failure = errno;
    ::close(ruleset);
    if (restricted) return Result::Applied;
    return failure == ENOSYS || failure == EOPNOTSUPP || failure == EPERM ? Result::Unavailable : Result::Failed;
}
#else
inline Result denyChangesAndNetwork() noexcept { return Result::Unavailable; }
#endif
}
