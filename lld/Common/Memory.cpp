//===- Memory.cpp ---------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "lld/Common/Memory.h"
#include "lld/Common/CommonLinkerContext.h"

using namespace llvm;
using namespace lld;

SpecificAllocBase *
lld::SpecificAllocBase::getOrCreate(void *tag, size_t size, size_t align,
                                    SpecificAllocBase *(&creator)(void *)) {
  auto &instances = context().instances;
  auto &instance = instances[tag];
  if (instance == nullptr) {
    void *storage = context().bAlloc.Allocate(size, align);
    instance = creator(storage);
  }
  return instance;
}

Arena::~Arena() {
  for (auto [p, size] : slabs)
    deallocate_buffer(p, size, alignof(std::max_align_t));
}

void *Arena::allocateSlow(size_t size, size_t align) {
  // Move to the next free slab if it is large enough. Otherwise insert a new
  // slab there: slabs double up to 64 MiB, and a larger request gets a slab of
  // its own size.
  size_t need = size + align + redzone;
  if (numSlabs == slabs.size() || slabs[numSlabs].second < need) {
    size_t slabSize = std::max(nextSlabSize, need);
    nextSlabSize = std::min<size_t>(nextSlabSize * 2, 64 << 20);
    auto *p = static_cast<char *>(
        allocate_buffer(slabSize, alignof(std::max_align_t)));
    __asan_poison_memory_region(p, slabSize);
    slabs.insert(slabs.begin() + numSlabs, {p, slabSize});
  }
  begin = cur = slabs[numSlabs].first;
  end = begin + slabs[numSlabs].second;
  ++numSlabs;
  return allocate(size, align);
}

void Arena::trim() {
  for (auto [p, size] : llvm::drop_begin(slabs, numSlabs))
    deallocate_buffer(p, size, alignof(std::max_align_t));
  slabs.truncate(numSlabs);
  if (numSlabs == 0)
    nextSlabSize = 64 << 10;
}

void Arena::release(Mark m) {
  assert(m.numSlabs <= numSlabs && "Arena::release mark out of order");
  if (m.numSlabs) {
    auto [p, size] = slabs[m.numSlabs - 1];
    assert(uintptr_t(m.cur) >= uintptr_t(p) &&
           uintptr_t(m.cur) <= uintptr_t(p + size) &&
           "Arena::release mark does not belong to this arena");
  } else {
    assert(m.cur == nullptr);
  }
#if LLVM_ADDRESS_SANITIZER_BUILD
  // Never reuse released addresses under ASan, so a dangling pointer from an
  // ended scope cannot be silently satisfied by a later allocation in the same
  // arena. Free whole released slabs immediately so ASan's quarantine tracks
  // them, and leave cur advanced past the poisoned tail of the mark's slab.
  if (m.numSlabs == numSlabs) {
    if (m.numSlabs)
      __asan_poison_memory_region(m.cur, cur - m.cur);
    return;
  }
  for (size_t i = m.numSlabs; i < numSlabs; ++i)
    deallocate_buffer(slabs[i].first, slabs[i].second,
                      alignof(std::max_align_t));
  slabs.erase(slabs.begin() + m.numSlabs, slabs.begin() + numSlabs);
  numSlabs = m.numSlabs;
  if (numSlabs == 0) {
    begin = cur = end = nullptr;
    return;
  }
  begin = slabs[numSlabs - 1].first;
  end = begin + slabs[numSlabs - 1].second;
  __asan_poison_memory_region(m.cur, end - m.cur);
  cur = end;
  return;
#endif
  numSlabs = m.numSlabs;
  if (numSlabs == 0) {
    begin = cur = end = nullptr;
    return;
  }
  begin = slabs[numSlabs - 1].first;
  end = begin + slabs[numSlabs - 1].second;
  cur = m.cur;
}
