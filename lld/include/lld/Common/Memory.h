//===- Memory.h -------------------------------------------------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file defines arena allocators.
//
// Almost all large objects, such as files, sections or symbols, are
// used for the entire lifetime of the linker once they are created.
// This usage characteristic makes arena allocator an attractive choice
// where the entire linker is one arena. With an arena, newly created
// objects belong to the arena and freed all at once when everything is done.
// Arena allocators are efficient and easy to understand.
// Most objects are allocated using the arena allocators defined by this file.
//
//===----------------------------------------------------------------------===//

#ifndef LLD_COMMON_MEMORY_H
#define LLD_COMMON_MEMORY_H

#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/Support/Allocator.h"
#include <algorithm>
#include <cassert>
#include <cstring>
#include <type_traits>
#include <utility>
#ifdef EXPENSIVE_CHECKS
#include <random>
#endif

namespace lld {
// Several functions in this file use thread_local allocators. The use cases
// assume that the return value outlives the containing parallelForEach (if
// one exists), which is currently guaranteed: when parallelForEach returns, the
// threads allocating the TLS are not destroyed.
//
// Note: Some ports (e.g. ELF) have lots of global states which are currently
// infeasible to remove, and context() just adds overhead with no benefit.
// Allocation performance is more important, so this file uses thread_local
// allocators instead of doing context indirection and pthread_getspecific.

inline llvm::BumpPtrAllocator &bAllocThreadLocal() {
  thread_local llvm::BumpPtrAllocator alloc;
  return alloc;
}

// A base class only used by the CommonLinkerContext to keep track of the
// SpecificAlloc<> instances.
struct SpecificAllocBase {
  virtual ~SpecificAllocBase() = default;
  static SpecificAllocBase *getOrCreate(void *tag, size_t size, size_t align,
                                        SpecificAllocBase *(&creator)(void *));
};

// An arena of specific types T, created on-demand.
template <class T> struct SpecificAlloc : public SpecificAllocBase {
  static SpecificAllocBase *create(void *storage) {
    return new (storage) SpecificAlloc<T>();
  }
  llvm::SpecificBumpPtrAllocator<T> alloc;
  static int tag;
};

// The address of this static member is only used as a key in
// CommonLinkerContext::instances. Its value does not matter.
template <class T> int SpecificAlloc<T>::tag = 0;

// Creates the arena on-demand on the first call; or returns it, if it was
// already created.
template <typename T>
inline llvm::SpecificBumpPtrAllocator<T> &getSpecificAllocSingleton() {
  SpecificAllocBase *instance = SpecificAllocBase::getOrCreate(
      &SpecificAlloc<T>::tag, sizeof(SpecificAlloc<T>),
      alignof(SpecificAlloc<T>), SpecificAlloc<T>::create);
  return ((SpecificAlloc<T> *)instance)->alloc;
}

// Creates new instances of T off a (almost) contiguous arena/object pool. The
// instances are destroyed whenever lldMain() goes out of scope.
template <typename T, typename... U> T *make(U &&...args) {
  return new (getSpecificAllocSingleton<T>().Allocate())
      T(std::forward<U>(args)...);
}

template <typename T>
inline llvm::SpecificBumpPtrAllocator<T> &
getSpecificAllocSingletonThreadLocal() {
  thread_local SpecificAlloc<T> instance;
  return instance.alloc;
}

// A bump allocator that frees all its memory at once when destroyed. Unlike
// BumpPtrAllocator, the most recent allocation can be resized in place, so a
// vector at the top of the arena grows and shrinks without copying, and
// release() rolls the arena back to a mark, keeping its slabs for reuse. An
// Arena is not thread-safe.
//
// Under AddressSanitizer, memory that is not allocated or has been released is
// poisoned, each allocation is followed by a poisoned redzone, and nothing is
// resized in place, so that growing an ArenaVector always moves it. Accessing
// memory past an allocation, rolled back by release(), or left behind by a
// vector that grew is reported like a heap overflow or use after free.
//
// Aligned to a cache line so that per-thread arenas in an array do not share
// one.
class alignas(64) Arena {
public:
  // A position in the arena.
  struct Mark {
    size_t numSlabs;
    char *cur;
  };

  Arena() = default;
  Arena(const Arena &) = delete;
  Arena &operator=(const Arena &) = delete;
  ~Arena();

  void *allocate(size_t size, size_t align) {
    // A nonzero size also sends an empty arena (cur == end == nullptr) to the
    // slow path. Compare as integers: aligning cur may move it past end.
    assert(size);
    if (LLVM_ADDRESS_SANITIZER_BUILD)
      align = std::max<size_t>(align, 8); // the shadow granule
    uintptr_t p = llvm::alignTo(reinterpret_cast<uintptr_t>(cur), align);
    if (LLVM_UNLIKELY(p + size + redzone > reinterpret_cast<uintptr_t>(end)))
      return allocateSlow(size, align);
    cur = reinterpret_cast<char *>(p + size + redzone);
    __asan_unpoison_memory_region(reinterpret_cast<void *>(p), size);
    return reinterpret_cast<void *>(p);
  }

  // If [p, p+oldSize) is the most recent allocation, resize it to newSize and
  // return true.
  bool resizeInPlace(void *p, size_t oldSize, size_t newSize) {
#if LLVM_ADDRESS_SANITIZER_BUILD || defined(EXPENSIVE_CHECKS)
    return false;
#endif
    // Compare addresses as integers: p may be in another slab.
    uintptr_t q = reinterpret_cast<uintptr_t>(p);
    if (!q || q < uintptr_t(begin) || q + oldSize != uintptr_t(cur) ||
        newSize > uintptr_t(end) - q)
      return false;
    cur = static_cast<char *>(p) + newSize;
    return true;
  }

  Mark mark() const { return {numSlabs, cur}; }
  // Free everything allocated after m was taken.
  void release(Mark m);
  // Free the slabs that release() kept for reuse.
  void trim();

private:
  void *allocateSlow(size_t size, size_t align);

#ifdef EXPENSIVE_CHECKS
  const size_t redzone =
      (LLVM_ADDRESS_SANITIZER_BUILD ? 16 : 0) +
      (([] {
         static const uint64_t seed = std::random_device{}();
         return seed;
       }() ^
        (reinterpret_cast<uintptr_t>(this) >> 6)) &
       48);
#else
  static constexpr size_t redzone = LLVM_ADDRESS_SANITIZER_BUILD ? 16 : 0;
#endif

  // The current slab is [begin, end), and slabs[numSlabs - 1] is its record.
  // Slabs at index numSlabs and above are free for reuse.
  char *begin = nullptr, *cur = nullptr, *end = nullptr;
  size_t numSlabs = 0;
  size_t nextSlabSize = 64 << 10;
  llvm::SmallVector<std::pair<char *, size_t>, 0> slabs;
};

// Rolls back an arena when it goes out of scope.
class ArenaScope {
  Arena &arena;
  Arena::Mark m;

public:
  explicit ArenaScope(Arena &a) : arena(a), m(a.mark()) {}
  ~ArenaScope() { arena.release(m); }
};

#ifndef NDEBUG
// The ArenaVector the calling thread has frozen, and its size at that time.
inline thread_local const void *frozenArenaVector;
inline thread_local uint32_t frozenArenaVectorSize;
#endif

// A vector of trivially copyable elements whose storage comes from an Arena
// passed to each allocating call. It does not remember the arena, and its
// destructor is trivial: the storage lives as long as the arena.
template <class T> class ArenaVector {
  static_assert(std::is_trivially_copyable_v<T>);
  T *ptr = nullptr;
  uint32_t sz = 0, cap = 0;

  void grow(Arena &a, size_t n) {
    assert(n <= UINT32_MAX);
    assert(frozenArenaVector != this && "ArenaVector grown while frozen");
    if (!a.resizeInPlace(ptr, cap * sizeof(T), n * sizeof(T))) {
      T *p = static_cast<T *>(a.allocate(n * sizeof(T), alignof(T)));
      if (sz)
        memcpy(static_cast<void *>(p), ptr, sz * sizeof(T));
      // Under ASan, make the old storage unaddressable, so that a reference
      // to an element taken before growth is reported when used. Under
      // EXPENSIVE_CHECKS without ASan, scribble it with 0xcd.
#if LLVM_ADDRESS_SANITIZER_BUILD
      __asan_poison_memory_region(ptr, cap * sizeof(T));
#elif defined(EXPENSIVE_CHECKS)
      if (ptr)
        memset(static_cast<void *>(ptr), 0xcd, cap * sizeof(T));
#endif
      ptr = p;
    }
    cap = n;
  }

  // Like SmallVector::growAndPushBack: kept out of line so that push_back's
  // fast path tail-calls it and needs no stack frame. x may alias an element:
  // the old storage stays valid after growth, except under ASan, which
  // poisons it, so x is copied first.
  using ValueParamT =
      std::conditional_t<sizeof(T) <= 2 * sizeof(void *), T, const T &>;
  LLVM_ATTRIBUTE_NOINLINE void growAndPushBack(Arena &a, ValueParamT x) {
    if (LLVM_ADDRESS_SANITIZER_BUILD) {
      T copy = x;
      grow(a);
      ptr[sz++] = copy;
      return;
    }
    grow(a);
    ptr[sz++] = x;
  }

public:
  using value_type = T;
  using iterator = T *;
  using const_iterator = const T *;

  ArenaVector() = default;
  ArenaVector(ArenaVector &&o) noexcept
      : ptr(std::exchange(o.ptr, nullptr)), sz(std::exchange(o.sz, 0)),
        cap(std::exchange(o.cap, 0)) {}
  ArenaVector &operator=(ArenaVector &&o) noexcept {
    ptr = std::exchange(o.ptr, nullptr);
    sz = std::exchange(o.sz, 0);
    cap = std::exchange(o.cap, 0);
    return *this;
  }
  // Copying a non-empty ArenaVector would alias storage (and under ASan,
  // growing either copy would poison the other's elements). lld only copies
  // empty ArenaVectors (e.g. a relocation section's relocations).
  ArenaVector(const ArenaVector &o) {
    assert(o.empty() && "copying non-empty ArenaVector aliases storage");
  }
  ArenaVector &operator=(const ArenaVector &o) {
    assert(o.empty() && "copying non-empty ArenaVector aliases storage");
    ptr = nullptr;
    sz = cap = 0;
    return *this;
  }

  void reserve(Arena &a, size_t n) {
    if (n > cap)
      grow(a, n);
  }
  void resize_for_overwrite(Arena &a, size_t n) {
    assert(frozenArenaVector != this && "ArenaVector modified while frozen");
    reserve(a, n);
    sz = n;
  }
  // Resize, zero-filling new elements.
  void resize(Arena &a, size_t n) {
    static_assert(std::is_trivially_default_constructible_v<T>);
    assert(frozenArenaVector != this && "ArenaVector modified while frozen");
    reserve(a, n);
    if (n > sz)
      memset(static_cast<void *>(ptr + sz), 0, (n - sz) * sizeof(T));
    sz = n;
  }
  // Return unused capacity to the arena if this is its most recent
  // allocation.
  void shrinkToFit(Arena &a) {
    if (a.resizeInPlace(ptr, cap * sizeof(T), sz * sizeof(T))) {
      cap = sz;
      if (sz == 0)
        ptr = nullptr;
    } else if (LLVM_ADDRESS_SANITIZER_BUILD && sz == 0 && ptr) {
      __asan_poison_memory_region(ptr, cap * sizeof(T));
      ptr = nullptr;
      cap = 0;
    }
  }
  // For a large T appended in a hot loop, check full() and grow out of line,
  // or reserve first, so the element is never passed to a slow path by
  // reference and is stored field by field into place instead of through a
  // stack temporary.
  bool full() const { return sz == cap; }
  // Double the capacity, to at least 4.
  void grow(Arena &a) { grow(a, std::max<size_t>(4, size_t(cap) * 2)); }
  void pushBackAssumeCapacity(const T &x) {
    assert(frozenArenaVector != this && "ArenaVector modified while frozen");
    assert(sz < cap);
    ptr[sz++] = x;
  }
  void push_back(Arena &a, ValueParamT x) {
    assert(frozenArenaVector != this && "ArenaVector modified while frozen");
    if (LLVM_UNLIKELY(sz == cap))
      return growAndPushBack(a, x);
    ptr[sz++] = x;
  }
  template <class... A> void emplace_back(Arena &a, A &&...args) {
    push_back(a, T(std::forward<A>(args)...));
  }
  void clear() {
    assert(frozenArenaVector != this && "ArenaVector modified while frozen");
    sz = 0;
  }

  // Between freeze() and unfreeze(), the calling thread must not change the
  // vector's size, so that pointers and references to elements stay valid
  // whether or not capacity happens to suffice. Growth asserts where it
  // happens; any other size change asserts in unfreeze(). Checked only with
  // assertions; one frozen vector per thread.
  void freeze() const {
#ifndef NDEBUG
    assert(!frozenArenaVector);
    frozenArenaVector = this;
    frozenArenaVectorSize = sz;
#endif
  }
  void unfreeze() const {
#ifndef NDEBUG
    assert(frozenArenaVector == this);
    assert(sz == frozenArenaVectorSize && "ArenaVector resized while frozen");
    frozenArenaVector = nullptr;
#endif
  }

  size_t size() const { return sz; }
  bool empty() const { return sz == 0; }
  T *data() { return ptr; }
  const T *data() const { return ptr; }
  T *begin() { return ptr; }
  T *end() { return ptr + sz; }
  const T *begin() const { return ptr; }
  const T *end() const { return ptr + sz; }
  T &operator[](size_t i) {
    assert(i < sz);
    return ptr[i];
  }
  const T &operator[](size_t i) const {
    assert(i < sz);
    return ptr[i];
  }
  T &back() {
    assert(sz);
    return ptr[sz - 1];
  }
  const T &back() const {
    assert(sz);
    return ptr[sz - 1];
  }
  operator llvm::ArrayRef<T>() const { return {ptr, sz}; }
  operator llvm::MutableArrayRef<T>() { return {ptr, sz}; }
};

inline Arena &threadLocalArena() {
  thread_local Arena a;
  return a;
}

// Create a new instance of T off a thread-local arena, used by code like
// parallel input section initialization.
template <typename T, typename... U> T *makeThreadLocal(U &&...args) {
  if constexpr (std::is_trivially_destructible_v<T>)
    return new (threadLocalArena().allocate(sizeof(T), alignof(T)))
        T(std::forward<U>(args)...);
  else
    return new (getSpecificAllocSingletonThreadLocal<T>().Allocate())
        T(std::forward<U>(args)...);
}

template <typename T> T *makeThreadLocalN(size_t n) {
  if constexpr (std::is_trivially_destructible_v<T>) {
    if (n == 0)
      return nullptr;
    return new (threadLocalArena().allocate(n * sizeof(T), alignof(T))) T[n];
  } else {
    return new (getSpecificAllocSingletonThreadLocal<T>().Allocate(n)) T[n];
  }
}

} // namespace lld

#endif
