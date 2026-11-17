//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// These factories reference every object file format. They live apart from
// the Binary, SymbolicFile and ObjectFile base classes so that a tool which
// only uses one format does not link all of them.
//
//===----------------------------------------------------------------------===//

#include "llvm/BinaryFormat/Magic.h"
#include "llvm/Object/Archive.h"
#include "llvm/Object/Error.h"

using namespace llvm;
using namespace llvm::object;

// picolld: only archives are supported.
Expected<std::unique_ptr<Binary>> object::createBinary(MemoryBufferRef Buffer,
                                                       LLVMContext *Context,
                                                       bool InitContent) {
  if (identify_magic(Buffer.getBuffer()) == file_magic::archive)
    return Archive::create(Buffer);
  return errorCodeToError(object_error::invalid_file_type);
}
