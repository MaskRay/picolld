cmake_minimum_required(VERSION 3.20)
project(picolld C CXX ASM)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(PICOLLD_ENABLE_ASSERTIONS "Enable assertions" OFF)
set(PICOLLD_ENABLE_ZLIB AUTO CACHE STRING "Use zlib for compressed sections (ON, OFF, AUTO)")
set(PICOLLD_ENABLE_ZSTD AUTO CACHE STRING "Use zstd for compressed sections (ON, OFF, AUTO)")
# Version reported by --version and written to .comment.
set(LLD_VERSION "24.0.0" CACHE STRING "LLD version string")
set(LLD_VENDOR "" CACHE STRING "Vendor prefix for the version string")

set(GEN ${CMAKE_CURRENT_BINARY_DIR}/include)

#===----------------------------------------------------------------------===#
# Host checks for llvm/Config/config.h
#===----------------------------------------------------------------------===#
include(CheckIncludeFile)
include(CheckSymbolExists)
include(CheckStructHasMember)
include(CheckCSourceCompiles)

find_package(Threads REQUIRED)
set(CMAKE_REQUIRED_LIBRARIES Threads::Threads)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  list(APPEND CMAKE_REQUIRED_DEFINITIONS -D_GNU_SOURCE)
endif()

if(UNIX)
  set(LLVM_ON_UNIX 1)
endif()

check_include_file(mach/mach.h HAVE_MACH_MACH_H)
check_include_file(malloc/malloc.h HAVE_MALLOC_MALLOC_H)
check_include_file(pthread.h HAVE_PTHREAD_H)
check_include_file(sys/mman.h HAVE_SYS_MMAN_H)
check_include_file(sysexits.h HAVE_SYSEXITS_H)
check_include_file(unistd.h HAVE_UNISTD_H)
check_include_file(sys/ioctl.h HAVE_SYS_IOCTL_H)
check_include_file(execinfo.h HAVE_EXECINFO_H)

check_symbol_exists(arc4random stdlib.h HAVE_DECL_ARC4RANDOM)
check_symbol_exists(_Unwind_Backtrace unwind.h HAVE__UNWIND_BACKTRACE)
check_symbol_exists(getpagesize unistd.h HAVE_GETPAGESIZE)
check_symbol_exists(sysconf unistd.h HAVE_SYSCONF)
check_symbol_exists(getrusage sys/resource.h HAVE_GETRUSAGE)
check_symbol_exists(isatty unistd.h HAVE_ISATTY)
check_symbol_exists(futimens sys/stat.h HAVE_FUTIMENS)
check_symbol_exists(futimes sys/time.h HAVE_FUTIMES)
check_symbol_exists(getauxval sys/auxv.h HAVE_GETAUXVAL)
check_symbol_exists(sigaltstack signal.h HAVE_SIGALTSTACK)
check_symbol_exists(mallinfo malloc.h HAVE_MALLINFO)
check_symbol_exists(mallinfo2 malloc.h HAVE_MALLINFO2)
check_symbol_exists(malloc_zone_statistics malloc/malloc.h HAVE_MALLOC_ZONE_STATISTICS)
check_symbol_exists(posix_spawn spawn.h HAVE_POSIX_SPAWN)
check_symbol_exists(pread unistd.h HAVE_PREAD)
check_symbol_exists(sbrk unistd.h HAVE_SBRK)
check_symbol_exists(strerror_r string.h HAVE_STRERROR_R)
check_symbol_exists(setenv stdlib.h HAVE_SETENV)
check_symbol_exists(pthread_getname_np pthread.h HAVE_PTHREAD_GETNAME_NP)
check_symbol_exists(pthread_setname_np pthread.h HAVE_PTHREAD_SETNAME_NP)
check_symbol_exists(pthread_rwlock_init pthread.h HAVE_PTHREAD_RWLOCK_INIT)
check_symbol_exists(proc_pid_rusage libproc.h HAVE_PROC_PID_RUSAGE)
set(CMAKE_REQUIRED_LIBRARIES ${CMAKE_DL_LIBS})
check_symbol_exists(dlopen dlfcn.h HAVE_DLOPEN)
unset(CMAKE_REQUIRED_LIBRARIES)
check_struct_has_member("struct stat" st_mtimespec.tv_nsec sys/stat.h
  HAVE_STRUCT_STAT_ST_MTIMESPEC_TV_NSEC)
check_struct_has_member("struct stat" st_mtim.tv_nsec sys/stat.h
  HAVE_STRUCT_STAT_ST_MTIM_TV_NSEC)

set(ENABLE_BACKTRACES 1)
if(HAVE_EXECINFO_H)
  check_symbol_exists(backtrace execinfo.h HAVE_BACKTRACE)
  set(BACKTRACE_HEADER execinfo.h)
endif()
set(LLVM_ENABLE_CRASH_DUMPS 0)
set(BUG_REPORT_URL "https://github.com/llvm/llvm-project/issues/")
set(PACKAGE_NAME picolld)
set(PACKAGE_VERSION ${LLD_VERSION})
execute_process(COMMAND ${CMAKE_C_COMPILER} -dumpmachine
  OUTPUT_VARIABLE LLVM_HOST_TRIPLE OUTPUT_STRIP_TRAILING_WHITESPACE)
set(LLVM_DEFAULT_TARGET_TRIPLE ${LLVM_HOST_TRIPLE})

#===----------------------------------------------------------------------===#
# Compression libraries
#===----------------------------------------------------------------------===#
set(LLVM_ENABLE_ZLIB 0)
if(NOT PICOLLD_ENABLE_ZLIB STREQUAL "OFF")
  if(PICOLLD_ENABLE_ZLIB STREQUAL "ON")
    find_package(ZLIB REQUIRED)
  else()
    find_package(ZLIB)
  endif()
  if(ZLIB_FOUND)
    set(LLVM_ENABLE_ZLIB 1)
  endif()
endif()

set(LLVM_ENABLE_ZSTD 0)
if(NOT PICOLLD_ENABLE_ZSTD STREQUAL "OFF")
  find_path(ZSTD_INCLUDE_DIR zstd.h)
  find_library(ZSTD_LIBRARY NAMES zstd)
  if(ZSTD_INCLUDE_DIR AND ZSTD_LIBRARY)
    set(LLVM_ENABLE_ZSTD 1)
  elseif(PICOLLD_ENABLE_ZSTD STREQUAL "ON")
    message(FATAL_ERROR "zstd not found")
  endif()
endif()

#===----------------------------------------------------------------------===#
# Generated headers
#===----------------------------------------------------------------------===#
set(LLVM_ENABLE_THREADS 1)
set(LLVM_HAS_ATOMICS 1)
set(LLVM_ENABLE_LZMA 0)
set(LLVM_UNREACHABLE_OPTIMIZE 1)
set(LLVM_ENABLE_IO_SANDBOX 0)
set(LLVM_ENABLE_DEBUGLOC_TRACKING_ORIGIN 0)
set(LLVM_ENABLE_REVERSE_ITERATION 0)
if(PICOLLD_ENABLE_ASSERTIONS)
  set(LLVM_ENABLE_ABI_BREAKING_CHECKS 1)
  set(LLVM_ENABLE_DUMP 1)
else()
  set(LLVM_ENABLE_ABI_BREAKING_CHECKS 0)
endif()
string(REPLACE "." ";" _lld_version_list ${LLD_VERSION})
list(GET _lld_version_list 0 LLVM_VERSION_MAJOR)
list(GET _lld_version_list 1 LLVM_VERSION_MINOR)
list(GET _lld_version_list 2 LLVM_VERSION_PATCH)

set(LLVM_CONFIG_DIR ${CMAKE_CURRENT_SOURCE_DIR}/llvm/include/llvm/Config)
configure_file(${LLVM_CONFIG_DIR}/config.h.cmake ${GEN}/llvm/Config/config.h)
configure_file(${LLVM_CONFIG_DIR}/llvm-config.h.cmake
  ${GEN}/llvm/Config/llvm-config.h)
configure_file(${LLVM_CONFIG_DIR}/abi-breaking.h.cmake
  ${GEN}/llvm/Config/abi-breaking.h)
file(WRITE ${GEN}/llvm/Support/VCSRevision.h.tmp
  "#undef LLVM_REVISION\n#undef LLVM_REPOSITORY\n")
configure_file(${GEN}/llvm/Support/VCSRevision.h.tmp
  ${GEN}/llvm/Support/VCSRevision.h COPYONLY)
if(LLD_VENDOR)
  set(_lld_vendor_def "#define LLD_VENDOR \"${LLD_VENDOR}\"\n")
endif()
file(WRITE ${GEN}/VCSVersion.inc.tmp
  "#undef LLD_REVISION\n#undef LLD_REPOSITORY\n${_lld_vendor_def}")
configure_file(${GEN}/VCSVersion.inc.tmp ${GEN}/VCSVersion.inc COPYONLY)
configure_file(lld/include/lld/Common/Version.inc.in
  ${GEN}/lld/Common/Version.inc)

#===----------------------------------------------------------------------===#
# Compiler flags
#===----------------------------------------------------------------------===#
add_compile_definitions(__STDC_CONSTANT_MACROS __STDC_FORMAT_MACROS
  __STDC_LIMIT_MACROS)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_compile_definitions(_GNU_SOURCE)
endif()
if(PICOLLD_ENABLE_ASSERTIONS)
  add_compile_options($<$<COMPILE_LANGUAGE:C,CXX>:-UNDEBUG>)
endif()
add_compile_options(-ffunction-sections -fdata-sections
  $<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions>
  $<$<COMPILE_LANGUAGE:CXX>:-fno-rtti>
  $<$<COMPILE_LANGUAGE:CXX>:-fvisibility-inlines-hidden>)
include_directories(${GEN}
  ${CMAKE_CURRENT_SOURCE_DIR}/llvm/include
  ${CMAKE_CURRENT_SOURCE_DIR}/lld/include)

#===----------------------------------------------------------------------===#
# Vendored LLVM libraries
#===----------------------------------------------------------------------===#
set(LLVM_LIB ${CMAKE_CURRENT_SOURCE_DIR}/llvm/lib)
file(GLOB llvm_sources CONFIGURE_DEPENDS
  ${LLVM_LIB}/BinaryFormat/*.cpp
  ${LLVM_LIB}/DebugInfo/DWARF/*.cpp
  ${LLVM_LIB}/DebugInfo/DWARF/LowLevel/*.cpp
  ${LLVM_LIB}/Demangle/*.cpp
  ${LLVM_LIB}/MC/*.cpp
  ${LLVM_LIB}/Object/*.cpp
  ${LLVM_LIB}/Option/*.cpp
  ${LLVM_LIB}/Support/*.cpp
  ${LLVM_LIB}/Support/*.c
  ${LLVM_LIB}/TargetParser/*.cpp
  ${LLVM_LIB}/Transforms/Utils/*.cpp)

set(BLAKE3 ${LLVM_LIB}/Support/BLAKE3)
list(APPEND llvm_sources ${BLAKE3}/blake3.c ${BLAKE3}/blake3_dispatch.c
  ${BLAKE3}/blake3_portable.c ${BLAKE3}/blake3_neon.c)
check_symbol_exists(__x86_64__ "" PICOLLD_X86_64)
if(PICOLLD_X86_64 AND NOT WIN32)
  list(APPEND llvm_sources
    ${BLAKE3}/blake3_sse2_x86-64_unix.S
    ${BLAKE3}/blake3_sse41_x86-64_unix.S
    ${BLAKE3}/blake3_avx2_x86-64_unix.S
    ${BLAKE3}/blake3_avx512_x86-64_unix.S)
  set_source_files_properties(${BLAKE3}/blake3_avx512_x86-64_unix.S
    PROPERTIES COMPILE_OPTIONS "-mavx512vl")
else()
  set_source_files_properties(${BLAKE3}/blake3_dispatch.c PROPERTIES
    COMPILE_DEFINITIONS
    "BLAKE3_NO_AVX512;BLAKE3_NO_AVX2;BLAKE3_NO_SSE41;BLAKE3_NO_SSE2")
endif()

add_library(picollvm STATIC ${llvm_sources})
target_link_libraries(picollvm PUBLIC Threads::Threads ${CMAKE_DL_LIBS})
if(LLVM_ENABLE_ZLIB)
  target_link_libraries(picollvm PUBLIC ZLIB::ZLIB)
endif()
if(LLVM_ENABLE_ZSTD)
  target_include_directories(picollvm PRIVATE ${ZSTD_INCLUDE_DIR})
  target_link_libraries(picollvm PUBLIC ${ZSTD_LIBRARY})
endif()

#===----------------------------------------------------------------------===#
# lld
#===----------------------------------------------------------------------===#
file(GLOB lld_sources CONFIGURE_DEPENDS
  lld/Common/*.cpp
  lld/ELF/*.cpp
  lld/ELF/Arch/*.cpp
  lld/tools/lld/lld.cpp)
add_executable(ld.lld ${lld_sources})
target_include_directories(ld.lld PRIVATE lld/ELF)
target_link_libraries(ld.lld PRIVATE picollvm)
if(APPLE)
  target_link_options(ld.lld PRIVATE -Wl,-dead_strip)
else()
  target_link_options(ld.lld PRIVATE -Wl,--gc-sections)
endif()
set_target_properties(ld.lld PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/bin)

install(TARGETS ld.lld RUNTIME DESTINATION bin)
