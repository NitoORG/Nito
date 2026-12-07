#pragma once
#include <openssl/crypto.h>
#include <cstddef>
#include <limits>
#include <new>
#include <type_traits>
#include <vector>
#include <atomic>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace SecureMemory {
inline constexpr std::size_t MaximumLockedAllocation = 64 * 1024;
enum class LockPolicy { BestEffort, Required };
class LockError final : public std::bad_alloc {
public:
    const char *what() const noexcept override { return "Could not access protected Nito data."; }
};
inline std::atomic_size_t failedLocks{0};
inline std::size_t lockFailures() noexcept { return failedLocks.load(std::memory_order_relaxed); }
inline std::size_t pageSize() noexcept {
    static const auto value = [] {
#ifdef _WIN32
        SYSTEM_INFO info{}; GetSystemInfo(&info); return std::size_t(info.dwPageSize);
#else
        const auto size = ::sysconf(_SC_PAGESIZE); return size > 0 ? std::size_t(size) : std::size_t(4096);
#endif
    }();
    return value;
}
inline std::size_t rounded(std::size_t size) {
    const auto page = pageSize();
    if (size > std::numeric_limits<std::size_t>::max() - 3 * page) throw std::bad_array_new_length();
    return ((size + page - 1) / page) * page;
}
inline void *allocate(std::size_t size, LockPolicy policy = LockPolicy::BestEffort) {
    if (!size) return nullptr;
    const auto page = pageSize(), payload = rounded(size), total = payload + 2 * page;
    if (policy == LockPolicy::Required && payload > MaximumLockedAllocation) throw LockError();
    bool locked = false;
#ifdef _WIN32
    auto *base = static_cast<unsigned char *>(VirtualAlloc(nullptr,total,MEM_RESERVE|MEM_COMMIT,PAGE_NOACCESS));
    if (!base) throw std::bad_alloc();
    auto *data = base + page; DWORD old = 0;
    if (!VirtualProtect(data,payload,PAGE_READWRITE,&old)) { VirtualFree(base,0,MEM_RELEASE); throw std::bad_alloc(); }
    if (payload <= MaximumLockedAllocation) locked = VirtualLock(data,payload) != 0;
#else
    auto *base = static_cast<unsigned char *>(::mmap(nullptr,total,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0));
    if (base == MAP_FAILED) throw std::bad_alloc();
    auto *data = base + page;
    if (::mprotect(data,payload,PROT_READ|PROT_WRITE) != 0) { ::munmap(base,total); throw std::bad_alloc(); }
#ifdef MADV_DONTDUMP
    ::madvise(data,payload,MADV_DONTDUMP);
#endif
#ifdef MADV_WIPEONFORK
    ::madvise(data,payload,MADV_WIPEONFORK);
#endif
    if (payload <= MaximumLockedAllocation) locked = ::mlock(data,payload) == 0;
#endif
    if (payload <= MaximumLockedAllocation && !locked) {
        failedLocks.fetch_add(1,std::memory_order_relaxed);
        if (policy == LockPolicy::Required) {
            OPENSSL_cleanse(data,payload);
#ifdef _WIN32
            VirtualFree(base,0,MEM_RELEASE);
#else
            ::munmap(base,total);
#endif
            throw LockError();
        }
    }
    return data;
}
inline void deallocate(void *pointer,std::size_t size) noexcept {
    if (!pointer) return;
    const auto page = pageSize(), payload = rounded(size);
    auto *base = static_cast<unsigned char *>(pointer) - page;
    OPENSSL_cleanse(pointer,payload);
#ifdef _WIN32
    if (payload <= MaximumLockedAllocation) VirtualUnlock(pointer,payload);
    VirtualFree(base,0,MEM_RELEASE);
#else
    if (payload <= MaximumLockedAllocation) ::munlock(pointer,payload);
    ::munmap(base,payload + 2 * page);
#endif
}
template<class T, LockPolicy Policy = LockPolicy::BestEffort> struct Allocator {
    using value_type = T;
    using is_always_equal = std::true_type;
    Allocator() noexcept = default;
    template<class U> Allocator(const Allocator<U,Policy> &) noexcept {}
    template<class U> struct rebind { using other = Allocator<U,Policy>; };
    T *allocate(std::size_t count) {
        static_assert(alignof(T) <= alignof(std::max_align_t));
        if (count > std::numeric_limits<std::size_t>::max()/sizeof(T)) throw std::bad_array_new_length();
        return static_cast<T *>(SecureMemory::allocate(count*sizeof(T),Policy));
    }
    void deallocate(T *value,std::size_t count) noexcept { SecureMemory::deallocate(value,count*sizeof(T)); }
    template<class U> bool operator==(const Allocator<U,Policy> &) const noexcept { return true; }
};
using Bytes = std::vector<unsigned char,Allocator<unsigned char>>;
using LockedBytes = std::vector<unsigned char,Allocator<unsigned char,LockPolicy::Required>>;
}
