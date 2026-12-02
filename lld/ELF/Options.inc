/*===- TableGen'erated file -------------------------------------*- C++ -*-===*\
|*                                                                            *|
|* Option Parsing Definitions                                                 *|
|*                                                                            *|
|* Automatically generated file, do not edit!                                 *|
|*                                                                            *|
\*===----------------------------------------------------------------------===*/

/////////
// Tables

#ifdef OPTTABLE_CODE
static llvm::opt::OptTable::Tables optionTables() {

#ifdef __GNUC__
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Woverlength-strings"
#endif
static constexpr char OptionStrTableStorage[] =
  "\0"
  "-\0"
  "--\0"
  "<input>\0"
  "<unknown>\0"
  "-(\0"
  "Alias for --start-group\0"
  "-)\0"
  "Alias for --end-group\0"
  "--allow-multiple-definition\0"
  "Allow multiple definitions\0"
  "--allow-shlib-undefined\0"
  "Allow unresolved references in shared libraries (default when linking a shared library)\0"
  "--android-memtag-note\0"
  "Emit the Android-specific legacy memtag note\0"
  "--apply-dynamic-relocs\0"
  "Apply link-time values for dynamic relocations\0"
  "--as-needed\0"
  "Only set DT_NEEDED for shared libraries if used\0"
  "--auxiliary\0"
  "Set DT_AUXILIARY field to the specified name\0"
  "--Bdynamic\0"
  "Link against shared libraries (default)\0"
  "--be8\0"
  "write a Big Endian ELF file using BE8 format (AArch32 only)\0"
  "--Bno-symbolic\0"
  "Don't bind default visibility defined symbols locally for -shared (default)\0"
  "--bp-compression-sort-section=\0"
  "Reorder input sections whose name matches <glob> to improve Lempel-Ziv compression, while letting users split sections into groups, run BP independently per group, and exclude unsuitable sections. layout_priority controls group placement order (default 0). match_priority resolves conflicts when multiple globs match (default: last match wins). May be specified multiple times\0"
  "<glob>[=<layout_priority>[=<match_priority>]]\0"
  "--bp-compression-sort-startup-functions\0"
  "When --irpgo-profile is specified, prioritize function similarity for compression in addition to startup time\0"
  "--bp-compression-sort=\0"
  "Improve Lempel-Ziv compression by grouping similar sections together. Deprecated. Please use --bp-compression-sort-section\0"
  "[none,function,data,both]\0"
  "--bp-startup-sort=\0"
  "Utilize a temporal profile file to reduce page faults during program startup\0"
  "[none,function]\0"
  "--branch-to-branch\0"
  "Enable branch-to-branch optimization (default at -O2)\0"
  "--Bshareable\0"
  "Alias for --shared\0"
  "--Bstatic\0"
  "Do not link against shared libraries\0"
  "--Bsymbolic-functions\0"
  "Bind default visibility defined function symbols locally for -shared\0"
  "--Bsymbolic-non-weak-functions\0"
  "Bind default visibility defined STB_GLOBAL function symbols locally for -shared\0"
  "--Bsymbolic-non-weak\0"
  "Bind default visibility defined STB_GLOBAL symbols locally for -shared\0"
  "--Bsymbolic\0"
  "Bind default visibility defined symbols locally for -shared\0"
  "--build-id=\0"
  "Generate build ID note\0"
  "[fast,md5,sha1,uuid,0x<hexstring>]\0"
  "--build-id\0"
  "Alias for --build-id=sha1\0"
  "sha1\0"
  "\0"
  "-b\0"
  "Alias for --format\0"
  "--call-graph-ordering-file\0"
  "Layout sections to optimize the given callgraph\0"
  "--call-graph-profile-sort=\0"
  "Reorder input sections with call graph profile using the specified algorithm (default: cdsort)\0"
  "[none,hfsort,cdsort]\0"
  "none,hfsort,cdsort\0"
  "--call_shared\0"
  "Alias for --Bdynamic\0"
  "--check-dynamic-relocations\0"
  "Perform additional validation of the written dynamic relocations\0"
  "--check-sections\0"
  "Check section addresses for overlaps (default)\0"
  "--chroot\0"
  "--cmse-implib\0"
  "Make the output library to be a CMSE secure code import library\0"
  "--color-diagnostics=\0"
  "Use colors in diagnostics (default: auto)\0"
  "[auto,always,never]\0"
  "--color-diagnostics\0"
  "Alias for --color-diagnostics=always\0"
  "always\0"
  "\0"
  "--compress-debug-sections\0"
  "Compress DWARF debug sections\0"
  "[none,zlib,zstd]\0"
  "--compress-sections\0"
  "Compress output sections that match the glob and do not have the SHF_ALLOC flag. The sections remain uncompressed if compressed content would be larger. The compression level is <level> (if specified) or a default speed-focused level\0"
  "<section-glob>={none,zlib,zstd}[:level]\0"
  "--cref\0"
  "Output cross reference table. If -Map is specified, print to the map file\0"
  "--debug-names\0"
  "Generate a merged .debug_names section\0"
  "--default-script\0"
  "In the absence of --script, read this default linker script\0"
  "--defsym\0"
  "Define a symbol alias\0"
  "<symbol>=<value>\0"
  "--demangle\0"
  "Demangle symbol names (default)\0"
  "--dependency-file\0"
  "Write a dependency file\0"
  "<file>\0"
  "--dependent-libraries\0"
  "Process dependent library specifiers from input files (default)\0"
  "--disable-new-dtags\0"
  "Disable new dynamic tags\0"
  "--disable-verify\0"
  "--discard-all\0"
  "Delete all local symbols\0"
  "--discard-locals\0"
  "Delete temporary local symbols\0"
  "--discard-none\0"
  "Keep all symbols in the symbol table\0"
  "--dn\0"
  "Alias for --Bstatic\0"
  "-dT\0"
  "Alias for --default-script\0"
  "--dynamic-linker\0"
  "Which dynamic linker to use\0"
  "--dynamic-list\0"
  "Similar to --export-dynamic-symbol-list. When creating a shared object, this additionally implies -Bsymbolic but does not set DF_SYMBOLIC\0"
  "--dy\0"
  "-d\0"
  "--EB\0"
  "Select the big-endian format in OUTPUT_FORMAT\0"
  "--eh-frame-hdr\0"
  "Request creation of .eh_frame_hdr section and PT_GNU_EH_FRAME segment header\0"
  "--EL\0"
  "Select the little-endian format in OUTPUT_FORMAT\0"
  "--emit-relocs\0"
  "Generate relocations in output\0"
  "--enable-new-dtags\0"
  "Enable new dynamic tags (default)\0"
  "--enable-non-contiguous-regions\0"
  "Spill input sections to later matching output sections to avoid memory region overflow\0"
  "--end-group\0"
  "Ignored for compatibility with GNU unless you pass --warn-backrefs\0"
  "--end-lib\0"
  "End a grouping of objects that should be treated as if they were together in an archive\0"
  "--entry\0"
  "Name of entry point symbol\0"
  "<entry>\0"
  "--error-handling-script\0"
  "Specify an error handling script\0"
  "--error-limit\0"
  "Maximum number of errors to emit before stopping (0 = no limit)\0"
  "--error-unresolved-symbols\0"
  "Report unresolved symbols as errors\0"
  "--exclude-libs\0"
  "Exclude static libraries from automatic export\0"
  "--execute-only\0"
  "Mark executable sections unreadable\0"
  "--export-dynamic-symbol-list\0"
  "Read a list of dynamic symbol patterns. Apply --export-dynamic-symbol on each pattern\0"
  "file\0"
  "--export-dynamic-symbol\0"
  "(executable) Put matched symbols in the dynamic symbol table. (shared object) References to matched non-local STV_DEFAULT symbols shouldn't be bound to definitions within the shared object. Does not imply -Bsymbolic.\0"
  "glob\0"
  "--export-dynamic\0"
  "Put symbols in the dynamic symbol table\0"
  "-E\0"
  "Alias for --export-dynamic\0"
  "-e\0"
  "Alias for --entry\0"
  "--fat-lto-objects\0"
  "Use the .llvm.lto section, which contains LLVM bitcode, in fat LTO object files to perform LTO.\0"
  "--fatal-warnings\0"
  "Treat warnings as errors\0"
  "--filter\0"
  "Set DT_FILTER field to the specified name\0"
  "--fini\0"
  "Specify a finalizer function\0"
  "<symbol>\0"
  "--fix-cortex-a53-843419\0"
  "Apply fixes for AArch64 Cortex-A53 erratum 843419\0"
  "--fix-cortex-a8\0"
  "Apply fixes for ARM Cortex-A8 erratum 657417\0"
  "--force-group-allocation\0"
  "Only meaningful for -r. Section groups are discarded. If two section group members are placed to the same output section, combine their relocations as well\0"
  "--format\0"
  "Change the input format of the inputs following this option\0"
  "[default,elf,binary]\0"
  "-F\0"
  "Alias for --filter\0"
  "-f\0"
  "Alias for --auxiliary\0"
  "--gc-sections\0"
  "Enable garbage collection of unused sections\0"
  "--gdb-index\0"
  "Generate .gdb_index section\0"
  "--gnu-unique\0"
  "Enable STB_GNU_UNIQUE symbol binding (default)\0"
  "-G\0"
  "-g\0"
  "--hash-style\0"
  "Specify hash style (sysv, gnu or both)\0"
  "--help\0"
  "Print option help\0"
  "-h\0"
  "Alias for --soname\0"
  "--icf=all\0"
  "Enable identical code folding\0"
  "--icf=none\0"
  "Disable identical code folding (default)\0"
  "--icf=safe\0"
  "Enable safe identical code folding\0"
  "--ignore-data-address-equality\0"
  "lld can break the address equality of data\0"
  "--ignore-function-address-equality\0"
  "lld can break the address equality of functions\0"
  "--image-base\0"
  "Set the base address\0"
  "--in-implib\0"
  "Read an existing CMSE secure code import library and preserve entry function addresses in the resulting new CMSE secure code import library (optional when creating a CMSE secure image)\0"
  "--init\0"
  "Specify an initializer function\0"
  "--irpgo-profile\0"
  "Read a temporary profile file for use with --bp-startup-sort=\0"
  "--just-symbols\0"
  "Just link symbols\0"
  "--keep-unique\0"
  "Do not fold this symbol during ICF\0"
  "--library-path=\0"
  "--library-path\0"
  "--library=\0"
  "--library\0"
  "--load-pass-plugin\0"
  "Load passes from plugin library\0"
  "--long-plt\0"
  "--lto-aa-pipeline=\0"
  "AA pipeline to run during LTO. Used in conjunction with -lto-newpm-passes\0"
  "--lto-basic-block-address-map\0"
  "Emit basic block address map for LTO\0"
  "--lto-basic-block-sections=\0"
  "Enable basic block sections for LTO\0"
  "--lto-CGO\0"
  "Codegen optimization level for LTO\0"
  "<cgopt-level>\0"
  "--lto-cs-profile-file=\0"
  "Context sensitive profile file path\0"
  "--lto-cs-profile-generate\0"
  "Perform context sensitive PGO instrumentation\0"
  "--lto-debug-pass-manager\0"
  "Debug new pass manager\0"
  "--lto-emit-asm\0"
  "Emit assembly code\0"
  "--lto-emit-llvm\0"
  "Emit LLVM-IR bitcode\0"
  "--lto-known-safe-vtables\0"
  "When --lto-validate-all-vtables-have-type-infos is enabled, skip validation on these vtables (_ZTV symbols)\0"
  "--lto-newpm-passes=\0"
  "Passes to run during LTO\0"
  "--lto-obj-path=\0"
  "--lto-O\0"
  "Optimization level for LTO\0"
  "<opt-level>\0"
  "--lto-partitions=\0"
  "Number of LTO codegen partitions\0"
  "--lto-pgo-warn-mismatch\0"
  "turn on warnings about profile cfg mismatch (default)\0"
  "--lto-sample-profile=\0"
  "Sample profile file path\0"
  "--lto-unique-basic-block-section-names\0"
  "Give unique names to every basic block section for LTO\0"
  "--lto-validate-all-vtables-have-type-infos\0"
  "Validate that all vtables have type infos for LTO link\0"
  "--lto-whole-program-visibility\0"
  "Asserts that the LTO link has whole program visibility\0"
  "--lto=\0"
  "Set LTO backend\0"
  "[full,thin]\0"
  "-L\0"
  "Add <dir> to the library search path\0"
  "<dir>\0"
  "-l\0"
  "Search for library <libname>\0"
  "<libname>\0"
  "--Map\0"
  "Print a link map to the specified file\0"
  "--merge-exidx-entries\0"
  "Enable merging .ARM.exidx entries (default)\0"
  "--mips-got-size\0"
  "Max size of a single MIPS GOT. 0x10000 by default.\0"
  "--mllvm\0"
  "Additional arguments to forward to LLVM's option processing\0"
  "--mmap-output-file\0"
  "Mmap the output file for writing (default)\0"
  "-M\0"
  "Alias for --print-map\0"
  "-m\0"
  "Set target emulation\0"
  "--nmagic\0"
  "Do not page align sections, link against static libraries.\0"
  "<magic>\0"
  "--no-add-needed\0"
  "--no-allow-multiple-definition\0"
  "Do not allow multiple definitions (default)\0"
  "--no-allow-shlib-undefined\0"
  "Do not allow unresolved references in shared libraries (default when linking an executable)\0"
  "--no-android-memtag-note\0"
  "\0"
  "\0"
  "--no-apply-dynamic-relocs\0"
  "Do not apply link-time values for dynamic relocations (default)\0"
  "--no-as-needed\0"
  "Always set DT_NEEDED for shared libraries (default)\0"
  "--no-bp-compression-sort-startup-functions\0"
  "--no-branch-to-branch\0"
  "Disable branch-to-branch optimization (default at -O0 and -O1)\0"
  "--no-call-graph-profile-sort\0"
  "none\0"
  "\0"
  "--no-check-dynamic-relocations\0"
  "Do not perform additional validation of the written dynamic relocations\0"
  "--no-check-sections\0"
  "Do not check section addresses for overlaps\0"
  "--no-color-diagnostics\0"
  "Alias for --color-diagnostics=never\0"
  "never\0"
  "\0"
  "--no-copy-dt-needed-entries\0"
  "--no-ctors-in-init-array\0"
  "--no-debug-names\0"
  "Do not generate a merged .debug_names section (default)\0"
  "--no-demangle\0"
  "Do not demangle symbol names\0"
  "--no-dependent-libraries\0"
  "Ignore dependent library specifiers from input files\0"
  "--no-dynamic-linker\0"
  "Inhibit output of .interp section\0"
  "--no-eh-frame-hdr\0"
  "Do not create .eh_frame_hdr section\0"
  "--no-execute-only\0"
  "Mark executable sections readable (default)\0"
  "--no-export-dynamic\0"
  "Do not put symbols in the dynamic symbol table (default)\0"
  "--no-fat-lto-objects\0"
  "Ignore the .llvm.lto section in relocatable object files (default).\0"
  "--no-fatal-warnings\0"
  "Do not treat warnings as errors (default)\0"
  "--no-gc-sections\0"
  "Disable garbage collection of unused sections (default)\0"
  "--no-gdb-index\0"
  "Do not generate .gdb_index section (default)\0"
  "--no-gnu-unique\0"
  "Disable STB_GNU_UNIQUE symbol binding\0"
  "--no-keep-memory\0"
  "--no-lto-basic-block-address-map\0"
  "Do not emit basic block address map for LTO (default)\0"
  "--no-lto-pgo-warn-mismatch\0"
  "turn off warnings about profile cfg mismatch\0"
  "--no-lto-unique-basic-block-section-names\0"
  "Do not give unique names to every basic block section for LTO (default)\0"
  "--no-lto-validate-all-vtables-have-type-infos\0"
  "Do not validate that all vtables have type infos for LTO link\0"
  "--no-lto-whole-program-visibility\0"
  "Asserts that the LTO link does not have whole program visibility\0"
  "--no-merge-exidx-entries\0"
  "Disable merging .ARM.exidx entries\0"
  "--no-mmap-output-file\0"
  "Do not mmap the output file for writing\0"
  "--no-nmagic\0"
  "Page align sections (default)\0"
  "--no-omagic\0"
  "Do not set the text data sections to be writable, page align sections (default)\0"
  "--no-optimize-bb-jumps\0"
  "Do not remove any direct jumps at the end to the next basic block (default)\0"
  "--no-pcrel-optimize\0"
  "(PowerPC64) Disable PC-relative optimizations\0"
  "--no-pie\0"
  "Do not create a position independent executable (default)\0"
  "--no-power10-stubs\0"
  "Alias for --power10-stubs=no\0"
  "no\0"
  "\0"
  "--no-print-gc-sections\0"
  "Do not list removed unused sections (default)\0"
  "--no-print-icf-sections\0"
  "Do not list identical folded sections (default)\0"
  "--no-relax-gp\0"
  "Disable global pointer relaxation (default)\0"
  "--no-relax\0"
  "Disable target-specific relaxations\0"
  "--no-rosegment\0"
  "Do not put read-only non-executable sections in their own segment\0"
  "--no-toc-optimize\0"
  "(PowerPC64) Disable TOC related optimizations\0"
  "--no-undefined-version\0"
  "Report version scripts that refer undefined symbols\0"
  "--no-undefined\0"
  "Report unresolved symbols even if the linker is creating a shared library\0"
  "--no-use-android-relr-tags\0"
  "Use SHT_RELR / DT_RELR* tags (default)\0"
  "--no-warn-backrefs\0"
  "Do not warn about backward symbol references to extract archive members (default)\0"
  "--no-warn-common\0"
  "Do not warn about duplicate common symbols (default)\0"
  "--no-warn-ifunc-textrel\0"
  "Do not warn about using ifunc symbols with text relocations (default)\0"
  "--no-warn-mismatch\0"
  "Suppress errors for certain unknown section types\0"
  "--no-warn-symbol-ordering\0"
  "Do not warn about problems with the symbol ordering file\0"
  "--no-warnings\0"
  "Suppress warnings and cancel --fatal-warnings\0"
  "--no-whole-archive\0"
  "Do not force load of all members in a static library (default)\0"
  "--no-xosegment\0"
  "Do not put execute-only sections in their own segment (default)\0"
  "--noinhibit-exec\0"
  "Retain the executable output file whenever it is still usable\0"
  "--non_shared\0"
  "--nostdlib\0"
  "Only search directories specified on the command line\0"
  "-N\0"
  "Alias for --omagic\0"
  "-n\0"
  "Alias for --nmagic\0"
  "--oformat\0"
  "Specify the binary format for the output object file\0"
  "[elf,binary]\0"
  "--omagic\0"
  "Set the text and data sections to be readable and writable, do not page align sections, link against static libraries\0"
  "--opt-remarks-filename\0"
  "YAML output file for optimization remarks\0"
  "--opt-remarks-format\0"
  "The format used for serializing remarks (default: YAML)\0"
  "--opt-remarks-hotness-threshold\0"
  "Minimum profile count required for an optimization remark to be output. Use 'auto' to apply the threshold from profile summary.\0"
  "<value>\0"
  "--opt-remarks-passes\0"
  "Regex for the passes that need to be serialized to the output file\0"
  "--opt-remarks-with-hotness\0"
  "Include hotness information in the optimization remarks file\0"
  "--optimize-bb-jumps\0"
  "Remove direct jumps at the end to the next basic block\0"
  "--orphan-handling\0"
  "Control how orphan sections are handled when linker script used\0"
  "--out-implib\0"
  "Output the CMSE secure code import library to <file> (required when creating a CMSE secure image)\0"
  "--output=\0"
  "Alias for -o\0"
  "--output\0"
  "-O\0"
  "Optimize output file size\0"
  "-o\0"
  "Path to file to write output\0"
  "<path>\0"
  "--pack-dyn-relocs\0"
  "Pack dynamic relocations in the given format\0"
  "[none,android,relr,android+relr]\0"
  "--package-metadata=\0"
  "Emit a percent-encoded string to the .note.package section\0"
  "--pass-plugin-arg\0"
  "Pass <arg> to the pass plugin named <plugin>\0"
  "<plugin>,<arg>\0"
  "--pcrel-optimize\0"
  "(PowerPC64) Enable PC-relative optimizations (default)\0"
  "--pic-executable\0"
  "Alias for --pie\0"
  "--pic-veneer\0"
  "Always generate position independent thunks (veneers)\0"
  "--pie\0"
  "Create a position independent executable\0"
  "--plugin-opt=-fresolution=\0"
  "--plugin-opt=-pass-through=\0"
  "--plugin-opt=-\0"
  "Specify an LLVM option for compatibility with LLVMgold.so\0"
  "--plugin-opt=cs-profile-generate\0"
  "Alias for --lto-cs-profile-generate\0"
  "--plugin-opt=cs-profile-path=\0"
  "Alias for --lto-cs-profile-file\0"
  "--plugin-opt=debug-pass-manager\0"
  "Alias for --lto-debug-pass-manager\0"
  "--plugin-opt=disable-verify\0"
  "Alias for --disable-verify\0"
  "--plugin-opt=dwo_dir=\0"
  "Directory to store .dwo files when LTO and debug fission are used\0"
  "--plugin-opt=emit-asm\0"
  "Alias for --lto-emit-asm\0"
  "--plugin-opt=emit-llvm\0"
  "Alias for --lto-emit-llvm\0"
  "--plugin-opt=jobs=\0"
  "Alias for --thinlto-jobs=\0"
  "--plugin-opt=lto-partitions=\0"
  "Alias for --lto-partitions\0"
  "--plugin-opt=mcpu=\0"
  "--plugin-opt=obj-path=\0"
  "Alias for --lto-obj-path=\0"
  "--plugin-opt=opt-remarks-filename=\0"
  "Alias for --opt-remarks-filename\0"
  "--plugin-opt=opt-remarks-format=\0"
  "Alias for --opt-remarks-format\0"
  "--plugin-opt=opt-remarks-hotness-threshold=\0"
  "Alias for --opt-remarks-hotness-threshold\0"
  "--plugin-opt=opt-remarks-passes=\0"
  "Alias for --opt-remarks-passes\0"
  "--plugin-opt=opt-remarks-with-hotness\0"
  "Alias for --opt-remarks-with-hotness\0"
  "--plugin-opt=O\0"
  "Alias for --lto-O\0"
  "--plugin-opt=sample-profile=\0"
  "Alias for --lto-sample-profile\0"
  "--plugin-opt=save-temps\0"
  "Alias for --save-temps\0"
  "--plugin-opt=stats-file=\0"
  "Filename to write LTO statistics to\0"
  "--plugin-opt=thinlto-emit-imports-files\0"
  "Alias for --thinlto-emit-imports-files\0"
  "--plugin-opt=thinlto-index-only=\0"
  "Alias for --thinlto-index-only=\0"
  "--plugin-opt=thinlto-index-only\0"
  "Alias for --thinlto-index-only\0"
  "--plugin-opt=thinlto-object-suffix-replace=\0"
  "Alias for --thinlto-object-suffix-replace=\0"
  "--plugin-opt=thinlto-prefix-replace=\0"
  "Alias for --thinlto-prefix-replace=\0"
  "--plugin-opt=thinlto\0"
  "--plugin-opt=time-trace=\0"
  "Alias for --time-trace=\0"
  "--plugin-opt=\0"
  "--plugin\0"
  "Ignored for compatibility with GNU linkers\0"
  "--pop-state\0"
  "Restore the states saved by --push-state\0"
  "--power10-stubs=\0"
  "Whether to use Power10 instructions in call stubs for R_PPC64_REL24_NOTOC and TOC/NOTOC interworking (yes (default): use; no: don't use). \"auto\" is currently the same as \"yes\"\0"
  "<mode>\0"
  "--power10-stubs\0"
  "Alias for --power10-stubs=auto\0"
  "yes\0"
  "\0"
  "--print-archive-stats=\0"
  "Write archive usage statistics to the specified file. Print the numbers of members and extracted members for each archive\0"
  "--print-gc-sections=\0"
  "List removed unused sections to <file>\0"
  "--print-gc-sections\0"
  "List removed unused sections\0"
  "--print-icf-sections\0"
  "List identical folded sections\0"
  "--print-map\0"
  "Print a link map to the standard output\0"
  "--print-memory-usage\0"
  "Report target memory usage\0"
  "--print-symbol-order\0"
  "Print a symbol order specified by --call-graph-ordering-file into the specified file\0"
  "--push-state\0"
  "Save the current state of --as-needed, -static and --whole-archive\0"
  "-q\0"
  "Alias for --emit-relocs\0"
  "--randomize-section-padding=\0"
  "Randomly insert padding between input sections and at the start of each segment using given seed\0"
  "--relax-gp\0"
  "Enable global pointer relaxation\0"
  "--relax\0"
  "Enable target-specific relaxations if supported (default)\0"
  "--relocatable\0"
  "Create relocatable object file\0"
  "--remap-inputs-file=\0"
  "Each line contains 'from-glob=to-file'. An input file matching <from-glob> is remapped to <to-file>\0"
  "--remap-inputs\0"
  "Remap input files matching <from-glob> to <to-file>\0"
  "<from-glob>=<to-file>\0"
  "--reproduce\0"
  "Write tar file containing inputs and command to reproduce link\0"
  "--retain-symbols-file\0"
  "Retain only the symbols listed in the file\0"
  "--rosegment\0"
  "Put read-only non-executable sections in their own segment (default)\0"
  "--rpath-link=\0"
  "--rpath-link\0"
  "--rpath\0"
  "Add a DT_RUNPATH to the output\0"
  "--rsp-quoting\0"
  "Quoting style for response files\0"
  "[posix,windows]\0"
  "-R\0"
  "Alias for --rpath\0"
  "-r\0"
  "Alias for --relocatable\0"
  "--save-temps=\0"
  "Save select intermediate LTO compilation results\0"
  "resolution,preopt,promote,internalize,import,opt,precodegen,prelink,combinedindex\0"
  "--save-temps\0"
  "Save intermediate LTO compilation results\0"
  "--script\0"
  "Read linker script\0"
  "--section-start\0"
  "Set address of section\0"
  "<address>\0"
  "--secure-plt\0"
  "--shared\0"
  "Build a shared object\0"
  "--shuffle-sections\0"
  "Shuffle matched sections using the given seed before mapping them to the output sections. If -1, reverse the section order. If 0, use a random seed\0"
  "<section-glob>=<seed>\0"
  "--soname\0"
  "Set DT_SONAME\0"
  "--sort-common\0"
  "--sort-section\0"
  "Specifies sections sorting rule when linkerscript is used\0"
  "--split-stack-adjust-size\0"
  "Specify adjustment to stack size when a split-stack function calls a non-split-stack function\0"
  "--start-group\0"
  "--start-lib\0"
  "Start a grouping of objects that should be treated as if they were together in an archive\0"
  "--static\0"
  "--stats\0"
  "--strip-all\0"
  "Strip all symbols. Implies --strip-debug\0"
  "--strip-debug\0"
  "Strip debugging information\0"
  "--symbol-ordering-file\0"
  "Layout sections to place symbols in the order specified by symbol ordering file\0"
  "--sysroot\0"
  "Set the system root\0"
  "-S\0"
  "Alias for --strip-debug\0"
  "-s\0"
  "Alias for --strip-all\0"
  "--target1-abs\0"
  "Interpret R_ARM_TARGET1 as R_ARM_ABS32 (default)\0"
  "--target1-rel\0"
  "Interpret R_ARM_TARGET1 as R_ARM_REL32\0"
  "--target2\0"
  "Interpret R_ARM_TARGET2 as <type>, where <type> is one of rel, abs, or got-rel\0"
  "<type>\0"
  "--Tbss\0"
  "Same as --section-start with .bss as the sectionname\0"
  "--Tdata\0"
  "Same as --section-start with .data as the sectionname\0"
  "--thinlto-cache-dir=\0"
  "Path to ThinLTO cached object file directory\0"
  "--thinlto-cache-policy\0"
  "Pruning policy for the ThinLTO cache\0"
  "--thinlto-distributor-arg\0"
  "Arguments to pass to the ThinLTO distributor\0"
  "--thinlto-distributor=\0"
  "Distributor to use for ThinLTO backend compilations. If specified, ThinLTO backend compilations will be distributed\0"
  "--thinlto-emit-imports-files\0"
  "--thinlto-emit-index-files\0"
  "--thinlto-index-only=\0"
  "--thinlto-index-only\0"
  "--thinlto-jobs=\0"
  "Number of ThinLTO jobs. Default to --threads=\0"
  "--thinlto-object-suffix-replace=\0"
  "--thinlto-prefix-replace=\0"
  "--thinlto-remote-compiler-arg\0"
  "Compiler arguments for the ThinLTO distributor to pass for ThinLTO backend compilations\0"
  "--thinlto-remote-compiler-prepend-arg\0"
  "Compiler prepend arguments for the ThinLTO distributor to pass for ThinLTO backend compilations\0"
  "--thinlto-remote-compiler=\0"
  "Compiler for the ThinLTO distributor to invoke for ThinLTO backend compilations\0"
  "--thinlto-single-module=\0"
  "Specify a single module to compile in ThinLTO mode, for debugging only\0"
  "--threads\0"
  "Number of threads. '1' disables multi-threading. By default all available hardware threads are used\0"
  "--time-trace-granularity\0"
  "Minimum time granularity (in microseconds) traced by time profiler\0"
  "--time-trace=\0"
  "Record time trace to <file>\0"
  "--time-trace\0"
  "Record time trace to file next to output\0"
  "--toc-optimize\0"
  "(PowerPC64) Enable TOC related optimizations (default)\0"
  "--trace-symbol\0"
  "Trace references to symbols\0"
  "--trace\0"
  "Print the names of the input files\0"
  "-Ttext-segment=\0"
  "-Ttext-segment\0"
  "--Ttext\0"
  "Same as --section-start with .text as the sectionname\0"
  "-T\0"
  "Alias for --script\0"
  "-t\0"
  "Alias for --trace\0"
  "--undefined-glob\0"
  "Force undefined symbol during linking\0"
  "<pattern>\0"
  "--undefined-version\0"
  "Allow unused version in version script (disabled by default)\0"
  "--undefined\0"
  "--unique\0"
  "Creates a separate output section for every orphan input section\0"
  "--unresolved-symbols\0"
  "Determine how to handle unresolved symbols\0"
  "--use-android-relr-tags\0"
  "Use SHT_ANDROID_RELR / DT_ANDROID_RELR* tags instead of SHT_RELR / DT_RELR*\0"
  "-u\0"
  "Alias for --undefined\0"
  "--verbose-bp-section-orderer\0"
  "Print information on balanced partitioning\0"
  "--verbose\0"
  "Verbose mode\0"
  "--version-script\0"
  "Read a version script\0"
  "--version\0"
  "Display the version number and exit\0"
  "--vs-diagnostics\0"
  "Format diagnostics for Visual Studio compatibility\0"
  "-V\0"
  "Alias for -v\0"
  "-v\0"
  "Display the version number\0"
  "--warn-backrefs-exclude\0"
  "Glob describing an archive (or an object file within --start-lib) which should be ignored for --warn-backrefs.\0"
  "<glob>\0"
  "--warn-backrefs\0"
  "Warn about backward symbol references to extract archive members\0"
  "--warn-common\0"
  "Warn about duplicate common symbols\0"
  "--warn-execstack\0"
  "--warn-ifunc-textrel\0"
  "Warn about using ifunc symbols with text relocations\0"
  "--warn-once\0"
  "--warn-shared-textrel\0"
  "--warn-symbol-ordering\0"
  "Warn about problems with the symbol ordering file (default)\0"
  "--warn-unresolved-symbols\0"
  "Report unresolved symbols as warnings\0"
  "--whole-archive\0"
  "Force load of all members in a static library\0"
  "--why-extract=\0"
  "Print to a file about why archive members are extracted\0"
  "--why-live\0"
  "Report a chain of references preventing garbage collection for each symbol matching <glob>\0"
  "--wrap\0"
  "Redirect symbol references to __wrap_symbol and __real_symbol references to symbol\0"
  "-w\0"
  "Alias for --no-warnings\0"
  "--xosegment\0"
  "Put execute-only sections in their own segment\0"
  "-X\0"
  "Alias for --discard-locals\0"
  "-x\0"
  "Alias for --discard-all\0"
  "-y\0"
  "Alias for --trace-symbol\0"
  "-z\0"
  "Linker option extensions\0"
  "<option>\0"
  ;
#ifdef __GNUC__
#pragma GCC diagnostic pop
#endif

static constexpr llvm::StringTable
OptionStrTable = OptionStrTableStorage;

  static constexpr llvm::StringTable::Offset OptionPrefixesTable[] = {
    0 /* prefixes */,
    1 /* prefixes */, 1 /* '-' */,
    2 /* prefixes */, 1 /* '-' */, 3 /* '--' */,
    1 /* prefixes */, 3 /* '--' */,
    2 /* prefixes */, 3 /* '--' */, 1 /* '-' */
  };

  static constexpr llvm::opt::OptTable::HelpTextVariant OptionHelpTextVariantsTable[] = {
    {0, 0},
  };

  static constexpr unsigned OptionSubCommandIDsTable[] = {
    0 /* subcommands */
  };

  static constexpr llvm::opt::OptTable::InfoExtra OptionInfoExtrasTable[] = {
    {0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {1113, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {1455, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {1577, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {2146, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {0, 2218, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {2443, 0, 2464, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {0, 0, 0, static_cast<unsigned>(HelpHidden), static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {2825, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {0, 2902, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {2966, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {3237, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {3519, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {3621, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {4803, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {5237, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {5483, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {5839, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {6233, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {7673, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {8166, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {8655, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {8707, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {8745, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {9180, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {0, 9739, 0, static_cast<unsigned>(HelpHidden), static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {0, 9971, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {0, 11843, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {13370, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {13812, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {14357, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {14427, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {14602, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {16877, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {0, 16931, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {18024, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {18380, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {0, 0, 18507, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {18711, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {18932, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {19802, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {21587, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {22382, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
    {23316, 0, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0},
  };

  static constexpr llvm::opt::OptTable::Info OptionInfoTable[] = {
    {6 /* <input> */, 0, 0, 0, 1, 0, llvm::opt::Option::InputClass},
    {14 /* <unknown> */, 0, 0, 0, 1, 0, llvm::opt::Option::UnknownClass},
    {24 /* -( */, 27, 0, 294, 1, 1, llvm::opt::Option::FlagClass},
    {51 /* -) */, 54, 0, 63, 1, 1, llvm::opt::Option::FlagClass},
    {76 /* --allow-multiple-definition */, 104, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {131 /* --allow-shlib-undefined */, 155, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {243 /* --android-memtag-note */, 265, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {310 /* --apply-dynamic-relocs */, 333, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {380 /* --as-needed */, 392, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {440 /* --auxiliary */, 452, 0, 0, 1, 8, llvm::opt::Option::SeparateOrEqClass},
    {497 /* --Bdynamic */, 508, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {548 /* --be8 */, 554, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {614 /* --Bno-symbolic */, 629, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {705 /* --bp-compression-sort-section= */, 736, 0, 0, 2, 6, llvm::opt::Option::JoinedClass},
    {1159 /* --bp-compression-sort-startup-functions */, 1199, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {1309 /* --bp-compression-sort= */, 1332, 0, 0, 3, 6, llvm::opt::Option::JoinedClass},
    {1481 /* --bp-startup-sort= */, 1500, 0, 0, 4, 6, llvm::opt::Option::JoinedClass},
    {1593 /* --branch-to-branch */, 1612, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {1666 /* --Bshareable */, 1679, 0, 288, 1, 8, llvm::opt::Option::FlagClass},
    {1698 /* --Bstatic */, 1708, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {1745 /* --Bsymbolic-functions */, 1767, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {1836 /* --Bsymbolic-non-weak-functions */, 1867, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {1947 /* --Bsymbolic-non-weak */, 1968, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {2039 /* --Bsymbolic */, 2051, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {2111 /* --build-id= */, 2123, 0, 0, 5, 8, llvm::opt::Option::JoinedClass},
    {2181 /* --build-id */, 2192, 0, 25, 6, 8, llvm::opt::Option::FlagClass},
    {2224 /* -b */, 2227, 0, 83, 1, 1, llvm::opt::Option::SeparateClass},
    {2246 /* --call-graph-ordering-file */, 2273, 0, 0, 1, 8, llvm::opt::Option::SeparateOrEqClass},
    {2321 /* --call-graph-profile-sort= */, 2348, 0, 0, 7, 6, llvm::opt::Option::JoinedClass},
    {2483 /* --call_shared */, 2497, 0, 11, 1, 8, llvm::opt::Option::FlagClass},
    {2518 /* --check-dynamic-relocations */, 2546, 0, 0, 8, 6, llvm::opt::Option::FlagClass},
    {2611 /* --check-sections */, 2628, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {2675 /* --chroot */, 0, 0, 0, 1, 6, llvm::opt::Option::SeparateClass},
    {2684 /* --cmse-implib */, 2698, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {2762 /* --color-diagnostics= */, 2783, 0, 0, 9, 6, llvm::opt::Option::JoinedClass},
    {2845 /* --color-diagnostics */, 2865, 0, 35, 10, 6, llvm::opt::Option::FlagClass},
    {2910 /* --compress-debug-sections */, 2936, 0, 0, 11, 8, llvm::opt::Option::SeparateOrEqClass},
    {2983 /* --compress-sections */, 3003, 0, 0, 12, 6, llvm::opt::Option::SeparateOrEqClass},
    {3277 /* --cref */, 3284, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {3358 /* --debug-names */, 3372, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {3411 /* --default-script */, 3428, 0, 0, 1, 6, llvm::opt::Option::SeparateOrEqClass},
    {3488 /* --defsym */, 3497, 0, 0, 13, 8, llvm::opt::Option::SeparateOrEqClass},
    {3536 /* --demangle */, 3547, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {3579 /* --dependency-file */, 3597, 0, 0, 14, 6, llvm::opt::Option::SeparateOrEqClass},
    {3628 /* --dependent-libraries */, 3650, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {3714 /* --disable-new-dtags */, 3734, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {3759 /* --disable-verify */, 0, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {3776 /* --discard-all */, 3790, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {3815 /* --discard-locals */, 3832, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {3863 /* --discard-none */, 3878, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {3915 /* --dn */, 3920, 0, 20, 1, 8, llvm::opt::Option::FlagClass},
    {3940 /* -dT */, 3944, 0, 41, 1, 1, llvm::opt::Option::SeparateClass},
    {3971 /* --dynamic-linker */, 3988, 0, 0, 1, 8, llvm::opt::Option::SeparateOrEqClass},
    {4016 /* --dynamic-list */, 4031, 0, 0, 14, 8, llvm::opt::Option::SeparateOrEqClass},
    {4169 /* --dy */, 2497, 0, 11, 1, 8, llvm::opt::Option::FlagClass},
    {4174 /* -d */, 0, 0, 0, 1, 1, llvm::opt::Option::FlagClass},
    {4177 /* --EB */, 4182, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {4228 /* --eh-frame-hdr */, 4243, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {4320 /* --EL */, 4325, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {4374 /* --emit-relocs */, 4388, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {4419 /* --enable-new-dtags */, 4438, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {4472 /* --enable-non-contiguous-regions */, 4504, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {4591 /* --end-group */, 4603, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {4670 /* --end-lib */, 4680, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {4768 /* --entry */, 4776, 0, 0, 15, 8, llvm::opt::Option::SeparateOrEqClass},
    {4811 /* --error-handling-script */, 4835, 0, 0, 1, 6, llvm::opt::Option::SeparateOrEqClass},
    {4868 /* --error-limit */, 4882, 0, 0, 1, 6, llvm::opt::Option::SeparateOrEqClass},
    {4946 /* --error-unresolved-symbols */, 4973, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {5009 /* --exclude-libs */, 5024, 0, 0, 1, 8, llvm::opt::Option::SeparateOrEqClass},
    {5071 /* --execute-only */, 5086, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {5122 /* --export-dynamic-symbol-list */, 5151, 0, 0, 16, 6, llvm::opt::Option::SeparateOrEqClass},
    {5242 /* --export-dynamic-symbol */, 5266, 0, 0, 17, 6, llvm::opt::Option::SeparateOrEqClass},
    {5488 /* --export-dynamic */, 5505, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {5545 /* -E */, 5548, 0, 73, 1, 1, llvm::opt::Option::FlagClass},
    {5575 /* -e */, 5578, 0, 65, 1, 1, llvm::opt::Option::JoinedOrSeparateClass},
    {5596 /* --fat-lto-objects */, 5614, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {5710 /* --fatal-warnings */, 5727, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {5752 /* --filter */, 5761, 0, 0, 1, 8, llvm::opt::Option::SeparateOrEqClass},
    {5803 /* --fini */, 5810, 0, 0, 18, 8, llvm::opt::Option::SeparateOrEqClass},
    {5848 /* --fix-cortex-a53-843419 */, 5872, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {5922 /* --fix-cortex-a8 */, 5938, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {5983 /* --force-group-allocation */, 6008, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {6164 /* --format */, 6173, 0, 0, 19, 8, llvm::opt::Option::SeparateOrEqClass},
    {6254 /* -F */, 6257, 0, 78, 1, 1, llvm::opt::Option::SeparateClass},
    {6276 /* -f */, 6279, 0, 10, 1, 1, llvm::opt::Option::SeparateClass},
    {6301 /* --gc-sections */, 6315, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {6360 /* --gdb-index */, 6372, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {6400 /* --gnu-unique */, 6413, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {6460 /* -G */, 0, 0, 0, 1, 1, llvm::opt::Option::JoinedOrSeparateClass},
    {6463 /* -g */, 0, 0, 0, 1, 1, llvm::opt::Option::FlagClass},
    {6466 /* --hash-style */, 6479, 0, 0, 1, 8, llvm::opt::Option::SeparateOrEqClass},
    {6518 /* --help */, 6525, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {6543 /* -h */, 6546, 0, 290, 1, 1, llvm::opt::Option::JoinedOrSeparateClass},
    {6565 /* --icf=all */, 6575, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {6605 /* --icf=none */, 6616, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {6657 /* --icf=safe */, 6668, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {6703 /* --ignore-data-address-equality */, 6734, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {6777 /* --ignore-function-address-equality */, 6812, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {6860 /* --image-base */, 6873, 0, 0, 1, 6, llvm::opt::Option::SeparateOrEqClass},
    {6894 /* --in-implib */, 6906, 0, 0, 14, 6, llvm::opt::Option::SeparateOrEqClass},
    {7091 /* --init */, 7098, 0, 0, 18, 8, llvm::opt::Option::SeparateOrEqClass},
    {7130 /* --irpgo-profile */, 7146, 0, 0, 1, 6, llvm::opt::Option::SeparateOrEqClass},
    {7208 /* --just-symbols */, 7223, 0, 0, 1, 8, llvm::opt::Option::SeparateOrEqClass},
    {7241 /* --keep-unique */, 7255, 0, 0, 1, 8, llvm::opt::Option::SeparateOrEqClass},
    {7290 /* --library-path= */, 0, 0, 131, 1, 8, llvm::opt::Option::JoinedClass},
    {7306 /* --library-path */, 0, 0, 131, 1, 8, llvm::opt::Option::SeparateClass},
    {7321 /* --library= */, 0, 0, 132, 1, 8, llvm::opt::Option::JoinedClass},
    {7332 /* --library */, 0, 0, 132, 1, 8, llvm::opt::Option::SeparateClass},
    {7342 /* --load-pass-plugin */, 7361, 0, 0, 1, 6, llvm::opt::Option::SeparateOrEqClass},
    {7393 /* --long-plt */, 0, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {7404 /* --lto-aa-pipeline= */, 7423, 0, 0, 1, 6, llvm::opt::Option::JoinedClass},
    {7497 /* --lto-basic-block-address-map */, 7527, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {7564 /* --lto-basic-block-sections= */, 7592, 0, 0, 1, 6, llvm::opt::Option::JoinedClass},
    {7628 /* --lto-CGO */, 7638, 0, 0, 20, 6, llvm::opt::Option::JoinedClass},
    {7687 /* --lto-cs-profile-file= */, 7710, 0, 0, 1, 6, llvm::opt::Option::JoinedClass},
    {7746 /* --lto-cs-profile-generate */, 7772, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {7818 /* --lto-debug-pass-manager */, 7843, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {7866 /* --lto-emit-asm */, 7881, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {7900 /* --lto-emit-llvm */, 7916, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {7937 /* --lto-known-safe-vtables */, 7962, 0, 0, 1, 6, llvm::opt::Option::SeparateOrEqClass},
    {8070 /* --lto-newpm-passes= */, 8090, 0, 0, 1, 6, llvm::opt::Option::JoinedClass},
    {8115 /* --lto-obj-path= */, 0, 0, 0, 1, 6, llvm::opt::Option::JoinedClass},
    {8131 /* --lto-O */, 8139, 0, 0, 21, 6, llvm::opt::Option::JoinedClass},
    {8178 /* --lto-partitions= */, 8196, 0, 0, 1, 6, llvm::opt::Option::JoinedClass},
    {8229 /* --lto-pgo-warn-mismatch */, 8253, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {8307 /* --lto-sample-profile= */, 8329, 0, 0, 1, 6, llvm::opt::Option::JoinedClass},
    {8354 /* --lto-unique-basic-block-section-names */, 8393, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {8448 /* --lto-validate-all-vtables-have-type-infos */, 8491, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {8546 /* --lto-whole-program-visibility */, 8577, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {8632 /* --lto= */, 8639, 0, 0, 22, 6, llvm::opt::Option::JoinedClass},
    {8667 /* -L */, 8670, 0, 0, 23, 1, llvm::opt::Option::JoinedOrSeparateClass},
    {8713 /* -l */, 8716, 0, 0, 24, 1, llvm::opt::Option::JoinedOrSeparateClass},
    {8755 /* --Map */, 8761, 0, 0, 1, 8, llvm::opt::Option::SeparateOrEqClass},
    {8800 /* --merge-exidx-entries */, 8822, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {8866 /* --mips-got-size */, 8882, 0, 0, 8, 8, llvm::opt::Option::SeparateOrEqClass},
    {8933 /* --mllvm */, 8941, 0, 0, 1, 8, llvm::opt::Option::SeparateOrEqClass},
    {9001 /* --mmap-output-file */, 9020, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {9063 /* -M */, 9066, 0, 263, 1, 1, llvm::opt::Option::FlagClass},
    {9088 /* -m */, 9091, 0, 0, 1, 1, llvm::opt::Option::JoinedOrSeparateClass},
    {9112 /* --nmagic */, 9121, 0, 0, 25, 8, llvm::opt::Option::FlagClass},
    {9188 /* --no-add-needed */, 0, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {9204 /* --no-allow-multiple-definition */, 9235, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {9279 /* --no-allow-shlib-undefined */, 9306, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {9398 /* --no-android-memtag-note */, 9423, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {9425 /* --no-apply-dynamic-relocs */, 9451, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {9515 /* --no-as-needed */, 9530, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {9582 /* --no-bp-compression-sort-startup-functions */, 9423, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {9625 /* --no-branch-to-branch */, 9647, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {9710 /* --no-call-graph-profile-sort */, 0, 0, 29, 26, 6, llvm::opt::Option::FlagClass},
    {9745 /* --no-check-dynamic-relocations */, 9776, 0, 0, 8, 6, llvm::opt::Option::FlagClass},
    {9848 /* --no-check-sections */, 9868, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {9912 /* --no-color-diagnostics */, 9935, 0, 35, 27, 6, llvm::opt::Option::FlagClass},
    {9978 /* --no-copy-dt-needed-entries */, 0, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {10006 /* --no-ctors-in-init-array */, 0, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {10031 /* --no-debug-names */, 10048, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {10104 /* --no-demangle */, 10118, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {10147 /* --no-dependent-libraries */, 10172, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {10225 /* --no-dynamic-linker */, 10245, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {10279 /* --no-eh-frame-hdr */, 10297, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {10333 /* --no-execute-only */, 10351, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {10395 /* --no-export-dynamic */, 10415, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {10472 /* --no-fat-lto-objects */, 10493, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {10561 /* --no-fatal-warnings */, 10581, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {10623 /* --no-gc-sections */, 10640, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {10696 /* --no-gdb-index */, 10711, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {10756 /* --no-gnu-unique */, 10772, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {10810 /* --no-keep-memory */, 0, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {10827 /* --no-lto-basic-block-address-map */, 10860, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {10914 /* --no-lto-pgo-warn-mismatch */, 10941, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {10986 /* --no-lto-unique-basic-block-section-names */, 11028, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {11100 /* --no-lto-validate-all-vtables-have-type-infos */, 11146, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {11208 /* --no-lto-whole-program-visibility */, 11242, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {11307 /* --no-merge-exidx-entries */, 11332, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {11367 /* --no-mmap-output-file */, 11389, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {11429 /* --no-nmagic */, 11441, 0, 0, 25, 8, llvm::opt::Option::FlagClass},
    {11471 /* --no-omagic */, 11483, 0, 0, 25, 8, llvm::opt::Option::FlagClass},
    {11563 /* --no-optimize-bb-jumps */, 11586, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {11662 /* --no-pcrel-optimize */, 11682, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {11728 /* --no-pie */, 11737, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {11795 /* --no-power10-stubs */, 11814, 0, 257, 28, 6, llvm::opt::Option::FlagClass},
    {11847 /* --no-print-gc-sections */, 11870, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {11916 /* --no-print-icf-sections */, 11940, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {11988 /* --no-relax-gp */, 12002, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {12046 /* --no-relax */, 12057, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {12093 /* --no-rosegment */, 12108, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {12174 /* --no-toc-optimize */, 12192, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {12238 /* --no-undefined-version */, 12261, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {12313 /* --no-undefined */, 12328, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {12402 /* --no-use-android-relr-tags */, 12429, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {12468 /* --no-warn-backrefs */, 12487, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {12569 /* --no-warn-common */, 12586, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {12639 /* --no-warn-ifunc-textrel */, 12663, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {12733 /* --no-warn-mismatch */, 12752, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {12802 /* --no-warn-symbol-ordering */, 12828, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {12885 /* --no-warnings */, 12899, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {12945 /* --no-whole-archive */, 12964, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {13027 /* --no-xosegment */, 13042, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {13106 /* --noinhibit-exec */, 13123, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {13185 /* --non_shared */, 3920, 0, 20, 1, 8, llvm::opt::Option::FlagClass},
    {13198 /* --nostdlib */, 13209, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {13263 /* -N */, 13266, 0, 204, 1, 1, llvm::opt::Option::FlagClass},
    {13285 /* -n */, 13288, 0, 140, 1, 1, llvm::opt::Option::FlagClass},
    {13307 /* --oformat */, 13317, 0, 0, 29, 6, llvm::opt::Option::SeparateOrEqClass},
    {13383 /* --omagic */, 13392, 0, 0, 25, 6, llvm::opt::Option::FlagClass},
    {13510 /* --opt-remarks-filename */, 13533, 0, 0, 1, 6, llvm::opt::Option::SeparateClass},
    {13575 /* --opt-remarks-format */, 13596, 0, 0, 1, 6, llvm::opt::Option::SeparateClass},
    {13652 /* --opt-remarks-hotness-threshold */, 13684, 0, 0, 30, 6, llvm::opt::Option::SeparateOrEqClass},
    {13820 /* --opt-remarks-passes */, 13841, 0, 0, 1, 6, llvm::opt::Option::SeparateClass},
    {13908 /* --opt-remarks-with-hotness */, 13935, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {13996 /* --optimize-bb-jumps */, 14016, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {14071 /* --orphan-handling */, 14089, 0, 0, 1, 8, llvm::opt::Option::SeparateOrEqClass},
    {14153 /* --out-implib */, 14166, 0, 0, 14, 6, llvm::opt::Option::SeparateOrEqClass},
    {14264 /* --output= */, 14274, 0, 216, 1, 6, llvm::opt::Option::JoinedClass},
    {14287 /* --output */, 14274, 0, 216, 1, 6, llvm::opt::Option::SeparateClass},
    {14296 /* -O */, 14299, 0, 0, 1, 1, llvm::opt::Option::JoinedOrSeparateClass},
    {14325 /* -o */, 14328, 0, 0, 31, 1, llvm::opt::Option::JoinedOrSeparateClass},
    {14364 /* --pack-dyn-relocs */, 14382, 0, 0, 32, 6, llvm::opt::Option::SeparateOrEqClass},
    {14460 /* --package-metadata= */, 14480, 0, 0, 1, 6, llvm::opt::Option::JoinedClass},
    {14539 /* --pass-plugin-arg */, 14557, 0, 0, 33, 6, llvm::opt::Option::SeparateOrEqClass},
    {14617 /* --pcrel-optimize */, 14634, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {14689 /* --pic-executable */, 14706, 0, 223, 1, 8, llvm::opt::Option::FlagClass},
    {14722 /* --pic-veneer */, 14735, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {14789 /* --pie */, 14795, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {14836 /* --plugin-opt=-fresolution= */, 0, 0, 0, 1, 8, llvm::opt::Option::JoinedClass},
    {14863 /* --plugin-opt=-pass-through= */, 0, 0, 0, 1, 8, llvm::opt::Option::JoinedClass},
    {14891 /* --plugin-opt=- */, 14906, 0, 0, 1, 8, llvm::opt::Option::JoinedClass},
    {14964 /* --plugin-opt=cs-profile-generate */, 14997, 0, 116, 1, 8, llvm::opt::Option::FlagClass},
    {15033 /* --plugin-opt=cs-profile-path= */, 15063, 0, 115, 1, 8, llvm::opt::Option::JoinedClass},
    {15095 /* --plugin-opt=debug-pass-manager */, 15127, 0, 117, 1, 8, llvm::opt::Option::FlagClass},
    {15162 /* --plugin-opt=disable-verify */, 15190, 0, 47, 1, 8, llvm::opt::Option::FlagClass},
    {15217 /* --plugin-opt=dwo_dir= */, 15239, 0, 0, 1, 8, llvm::opt::Option::JoinedClass},
    {15305 /* --plugin-opt=emit-asm */, 15327, 0, 118, 1, 8, llvm::opt::Option::FlagClass},
    {15352 /* --plugin-opt=emit-llvm */, 15375, 0, 119, 1, 8, llvm::opt::Option::FlagClass},
    {15401 /* --plugin-opt=jobs= */, 15420, 0, 317, 1, 8, llvm::opt::Option::JoinedClass},
    {15446 /* --plugin-opt=lto-partitions= */, 15475, 0, 124, 1, 8, llvm::opt::Option::JoinedClass},
    {15502 /* --plugin-opt=mcpu= */, 0, 0, 0, 1, 8, llvm::opt::Option::JoinedClass},
    {15521 /* --plugin-opt=obj-path= */, 15544, 0, 122, 1, 8, llvm::opt::Option::JoinedClass},
    {15570 /* --plugin-opt=opt-remarks-filename= */, 15605, 0, 205, 1, 8, llvm::opt::Option::JoinedClass},
    {15638 /* --plugin-opt=opt-remarks-format= */, 15671, 0, 206, 1, 8, llvm::opt::Option::JoinedClass},
    {15702 /* --plugin-opt=opt-remarks-hotness-threshold= */, 15746, 0, 207, 1, 8, llvm::opt::Option::JoinedClass},
    {15788 /* --plugin-opt=opt-remarks-passes= */, 15821, 0, 208, 1, 8, llvm::opt::Option::JoinedClass},
    {15852 /* --plugin-opt=opt-remarks-with-hotness */, 15890, 0, 209, 1, 8, llvm::opt::Option::FlagClass},
    {15927 /* --plugin-opt=O */, 15942, 0, 123, 1, 8, llvm::opt::Option::JoinedClass},
    {15960 /* --plugin-opt=sample-profile= */, 15989, 0, 126, 1, 8, llvm::opt::Option::JoinedClass},
    {16020 /* --plugin-opt=save-temps */, 16044, 0, 284, 1, 8, llvm::opt::Option::FlagClass},
    {16067 /* --plugin-opt=stats-file= */, 16092, 0, 0, 1, 8, llvm::opt::Option::JoinedClass},
    {16128 /* --plugin-opt=thinlto-emit-imports-files */, 16168, 0, 313, 1, 8, llvm::opt::Option::FlagClass},
    {16207 /* --plugin-opt=thinlto-index-only= */, 16240, 0, 315, 1, 8, llvm::opt::Option::JoinedClass},
    {16272 /* --plugin-opt=thinlto-index-only */, 16304, 0, 316, 1, 8, llvm::opt::Option::FlagClass},
    {16335 /* --plugin-opt=thinlto-object-suffix-replace= */, 16379, 0, 318, 1, 8, llvm::opt::Option::JoinedClass},
    {16422 /* --plugin-opt=thinlto-prefix-replace= */, 16459, 0, 319, 1, 8, llvm::opt::Option::JoinedClass},
    {16495 /* --plugin-opt=thinlto */, 0, 0, 0, 1, 8, llvm::opt::Option::JoinedClass},
    {16516 /* --plugin-opt=time-trace= */, 16541, 0, 326, 1, 8, llvm::opt::Option::JoinedClass},
    {16565 /* --plugin-opt= */, 0, 0, 0, 1, 8, llvm::opt::Option::JoinedClass},
    {16579 /* --plugin */, 16588, 0, 0, 1, 8, llvm::opt::Option::SeparateOrEqClass},
    {16631 /* --pop-state */, 16643, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {16684 /* --power10-stubs= */, 16701, 0, 0, 34, 6, llvm::opt::Option::JoinedClass},
    {16884 /* --power10-stubs */, 16900, 0, 257, 35, 6, llvm::opt::Option::FlagClass},
    {16936 /* --print-archive-stats= */, 16959, 0, 0, 1, 8, llvm::opt::Option::JoinedClass},
    {17081 /* --print-gc-sections= */, 17102, 0, 0, 14, 6, llvm::opt::Option::JoinedClass},
    {17141 /* --print-gc-sections */, 17161, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {17190 /* --print-icf-sections */, 17211, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {17242 /* --print-map */, 17254, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {17294 /* --print-memory-usage */, 17315, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {17342 /* --print-symbol-order */, 17363, 0, 0, 1, 8, llvm::opt::Option::SeparateOrEqClass},
    {17448 /* --push-state */, 17461, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {17528 /* -q */, 17531, 0, 60, 1, 1, llvm::opt::Option::FlagClass},
    {17555 /* --randomize-section-padding= */, 17584, 0, 0, 1, 6, llvm::opt::Option::JoinedClass},
    {17681 /* --relax-gp */, 17692, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {17725 /* --relax */, 17733, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {17791 /* --relocatable */, 17805, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {17836 /* --remap-inputs-file= */, 17857, 0, 0, 14, 6, llvm::opt::Option::JoinedClass},
    {17957 /* --remap-inputs */, 17972, 0, 0, 36, 6, llvm::opt::Option::SeparateOrEqClass},
    {18046 /* --reproduce */, 18058, 0, 0, 1, 6, llvm::opt::Option::SeparateOrEqClass},
    {18121 /* --retain-symbols-file */, 18143, 0, 0, 14, 8, llvm::opt::Option::SeparateOrEqClass},
    {18186 /* --rosegment */, 18198, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {18267 /* --rpath-link= */, 0, 0, 0, 1, 8, llvm::opt::Option::JoinedClass},
    {18281 /* --rpath-link */, 0, 0, 0, 1, 8, llvm::opt::Option::SeparateClass},
    {18294 /* --rpath */, 18302, 0, 0, 1, 8, llvm::opt::Option::SeparateOrEqClass},
    {18333 /* --rsp-quoting */, 18347, 0, 0, 37, 6, llvm::opt::Option::SeparateOrEqClass},
    {18396 /* -R */, 18399, 0, 279, 1, 1, llvm::opt::Option::JoinedOrSeparateClass},
    {18417 /* -r */, 18420, 0, 271, 1, 1, llvm::opt::Option::FlagClass},
    {18444 /* --save-temps= */, 18458, 0, 0, 38, 6, llvm::opt::Option::JoinedClass},
    {18589 /* --save-temps */, 18602, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {18644 /* --script */, 18653, 0, 0, 1, 8, llvm::opt::Option::SeparateOrEqClass},
    {18672 /* --section-start */, 18688, 0, 0, 39, 8, llvm::opt::Option::SeparateOrEqClass},
    {18721 /* --secure-plt */, 0, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {18734 /* --shared */, 18743, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {18765 /* --shuffle-sections */, 18784, 0, 0, 40, 6, llvm::opt::Option::SeparateOrEqClass},
    {18954 /* --soname */, 18963, 0, 0, 1, 8, llvm::opt::Option::SeparateOrEqClass},
    {18977 /* --sort-common */, 0, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {18991 /* --sort-section */, 19006, 0, 0, 1, 8, llvm::opt::Option::SeparateOrEqClass},
    {19064 /* --split-stack-adjust-size */, 19090, 0, 0, 30, 8, llvm::opt::Option::SeparateOrEqClass},
    {19184 /* --start-group */, 4603, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {19198 /* --start-lib */, 19210, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {19300 /* --static */, 3920, 0, 20, 1, 8, llvm::opt::Option::FlagClass},
    {19309 /* --stats */, 0, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {19317 /* --strip-all */, 19329, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {19370 /* --strip-debug */, 19384, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {19412 /* --symbol-ordering-file */, 19435, 0, 0, 1, 6, llvm::opt::Option::SeparateOrEqClass},
    {19515 /* --sysroot */, 19525, 0, 0, 1, 8, llvm::opt::Option::SeparateOrEqClass},
    {19545 /* -S */, 19548, 0, 299, 1, 1, llvm::opt::Option::FlagClass},
    {19572 /* -s */, 19575, 0, 298, 1, 1, llvm::opt::Option::FlagClass},
    {19597 /* --target1-abs */, 19611, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {19660 /* --target1-rel */, 19674, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {19713 /* --target2 */, 19723, 0, 0, 41, 8, llvm::opt::Option::SeparateOrEqClass},
    {19809 /* --Tbss */, 19816, 0, 0, 1, 8, llvm::opt::Option::SeparateOrEqClass},
    {19869 /* --Tdata */, 19877, 0, 0, 1, 8, llvm::opt::Option::SeparateOrEqClass},
    {19931 /* --thinlto-cache-dir= */, 19952, 0, 0, 1, 6, llvm::opt::Option::JoinedClass},
    {19997 /* --thinlto-cache-policy */, 20020, 0, 0, 1, 6, llvm::opt::Option::SeparateOrEqClass},
    {20057 /* --thinlto-distributor-arg */, 20083, 0, 0, 1, 6, llvm::opt::Option::SeparateOrEqClass},
    {20128 /* --thinlto-distributor= */, 20151, 0, 0, 1, 6, llvm::opt::Option::JoinedClass},
    {20267 /* --thinlto-emit-imports-files */, 0, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {20296 /* --thinlto-emit-index-files */, 0, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {20323 /* --thinlto-index-only= */, 0, 0, 0, 1, 6, llvm::opt::Option::JoinedClass},
    {20345 /* --thinlto-index-only */, 0, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {20366 /* --thinlto-jobs= */, 20382, 0, 0, 1, 6, llvm::opt::Option::JoinedClass},
    {20428 /* --thinlto-object-suffix-replace= */, 0, 0, 0, 1, 6, llvm::opt::Option::JoinedClass},
    {20461 /* --thinlto-prefix-replace= */, 0, 0, 0, 1, 6, llvm::opt::Option::JoinedClass},
    {20487 /* --thinlto-remote-compiler-arg */, 20517, 0, 0, 1, 6, llvm::opt::Option::SeparateOrEqClass},
    {20605 /* --thinlto-remote-compiler-prepend-arg */, 20643, 0, 0, 1, 6, llvm::opt::Option::SeparateOrEqClass},
    {20739 /* --thinlto-remote-compiler= */, 20766, 0, 0, 1, 6, llvm::opt::Option::JoinedClass},
    {20846 /* --thinlto-single-module= */, 20871, 0, 0, 1, 6, llvm::opt::Option::JoinedClass},
    {20942 /* --threads */, 20952, 0, 0, 1, 6, llvm::opt::Option::SeparateOrEqClass},
    {21052 /* --time-trace-granularity */, 21077, 0, 0, 1, 6, llvm::opt::Option::SeparateOrEqClass},
    {21144 /* --time-trace= */, 21158, 0, 0, 14, 6, llvm::opt::Option::JoinedClass},
    {21186 /* --time-trace */, 21199, 0, 326, 1, 6, llvm::opt::Option::FlagClass},
    {21240 /* --toc-optimize */, 21255, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {21310 /* --trace-symbol */, 21325, 0, 0, 1, 8, llvm::opt::Option::SeparateOrEqClass},
    {21353 /* --trace */, 21361, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {21396 /* -Ttext-segment= */, 0, 0, 332, 1, 3, llvm::opt::Option::JoinedClass},
    {21412 /* -Ttext-segment */, 0, 0, 0, 1, 3, llvm::opt::Option::SeparateClass},
    {21427 /* --Ttext */, 21435, 0, 0, 1, 8, llvm::opt::Option::SeparateOrEqClass},
    {21489 /* -T */, 21492, 0, 285, 1, 1, llvm::opt::Option::JoinedOrSeparateClass},
    {21511 /* -t */, 21514, 0, 330, 1, 1, llvm::opt::Option::FlagClass},
    {21532 /* --undefined-glob */, 21549, 0, 0, 42, 6, llvm::opt::Option::SeparateOrEqClass},
    {21597 /* --undefined-version */, 21617, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {21678 /* --undefined */, 21549, 0, 0, 18, 8, llvm::opt::Option::SeparateOrEqClass},
    {21690 /* --unique */, 21699, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {21764 /* --unresolved-symbols */, 21785, 0, 0, 1, 8, llvm::opt::Option::SeparateOrEqClass},
    {21828 /* --use-android-relr-tags */, 21852, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {21928 /* -u */, 21931, 0, 338, 1, 1, llvm::opt::Option::JoinedOrSeparateClass},
    {21953 /* --verbose-bp-section-orderer */, 21982, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {22025 /* --verbose */, 22035, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {22048 /* --version-script */, 22065, 0, 0, 1, 8, llvm::opt::Option::SeparateOrEqClass},
    {22087 /* --version */, 22097, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {22133 /* --vs-diagnostics */, 22150, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {22201 /* -V */, 22204, 0, 349, 1, 1, llvm::opt::Option::FlagClass},
    {22217 /* -v */, 22220, 0, 0, 1, 1, llvm::opt::Option::FlagClass},
    {22247 /* --warn-backrefs-exclude */, 22271, 0, 0, 43, 6, llvm::opt::Option::SeparateOrEqClass},
    {22389 /* --warn-backrefs */, 22405, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {22470 /* --warn-common */, 22484, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {22520 /* --warn-execstack */, 0, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {22537 /* --warn-ifunc-textrel */, 22558, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {22611 /* --warn-once */, 0, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {22623 /* --warn-shared-textrel */, 0, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {22645 /* --warn-symbol-ordering */, 22668, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {22728 /* --warn-unresolved-symbols */, 22754, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {22792 /* --whole-archive */, 22808, 0, 0, 1, 8, llvm::opt::Option::FlagClass},
    {22854 /* --why-extract= */, 22869, 0, 0, 1, 6, llvm::opt::Option::JoinedClass},
    {22925 /* --why-live */, 22936, 0, 0, 43, 6, llvm::opt::Option::SeparateOrEqClass},
    {23027 /* --wrap */, 23034, 0, 0, 18, 8, llvm::opt::Option::SeparateOrEqClass},
    {23117 /* -w */, 23120, 0, 195, 1, 1, llvm::opt::Option::FlagClass},
    {23144 /* --xosegment */, 23156, 0, 0, 1, 6, llvm::opt::Option::FlagClass},
    {23203 /* -X */, 23206, 0, 49, 1, 1, llvm::opt::Option::FlagClass},
    {23233 /* -x */, 23236, 0, 48, 1, 1, llvm::opt::Option::FlagClass},
    {23260 /* -y */, 23263, 0, 329, 1, 1, llvm::opt::Option::JoinedOrSeparateClass},
    {23288 /* -z */, 23291, 0, 0, 44, 1, llvm::opt::Option::JoinedOrSeparateClass},
  };

  return {OptionStrTable, OptionPrefixesTable,
          OptionInfoTable, OptionInfoExtrasTable, OptionHelpTextVariantsTable, {}, OptionSubCommandIDsTable};
}
#undef OPTTABLE_CODE
#endif // OPTTABLE_CODE

/////////
// ValuesCode

#ifdef OPTTABLE_VALUES_CODE
static llvm::StringRef getOptionValuesCode(unsigned ID) {
  switch (ID) {
  }
  return {};
}
#undef OPTTABLE_VALUES_CODE
#endif // OPTTABLE_VALUES_CODE
/////////
// Groups

#ifdef OPTION

//////////
// Options

OPTION(0, 6 /* <input> */, INPUT, Input, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(0, 14 /* <unknown> */, UNKNOWN, Unknown, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(1, 24 /* -( */, anonymous_36, Flag, INVALID, start_group, 0, 0, static_cast<unsigned>(DefaultVis), 0, 27, 0, 0, 0, 0)
OPTION(1, 51 /* -) */, anonymous_16, Flag, INVALID, end_group, 0, 0, static_cast<unsigned>(DefaultVis), 0, 54, 0, 0, 0, 0)
OPTION(8, 76 /* --allow-multiple-definition */, allow_multiple_definition, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 104, 0, 0, 0, 0)
OPTION(8, 131 /* --allow-shlib-undefined */, allow_shlib_undefined, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 155, 0, 0, 0, 0)
OPTION(6, 243 /* --android-memtag-note */, android_memtag_note, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 265, 0, 0, 0, 0)
OPTION(6, 310 /* --apply-dynamic-relocs */, apply_dynamic_relocs, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 333, 0, 0, 0, 0)
OPTION(8, 380 /* --as-needed */, as_needed, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 392, 0, 0, 0, 0)
OPTION(8, 440 /* --auxiliary */, auxiliary, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 452, 0, 0, 0, 0)
OPTION(8, 497 /* --Bdynamic */, Bdynamic, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 508, 0, 0, 0, 0)
OPTION(8, 548 /* --be8 */, be8, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 554, 0, 0, 0, 0)
OPTION(8, 614 /* --Bno-symbolic */, Bno_symbolic, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 629, 0, 0, 0, 0)
OPTION(6, 705 /* --bp-compression-sort-section= */, bp_compression_sort_section, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 736, 0, 1113, 0, 0)
OPTION(6, 1159 /* --bp-compression-sort-startup-functions */, bp_compression_sort_startup_functions, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 1199, 0, 0, 0, 0)
OPTION(6, 1309 /* --bp-compression-sort= */, bp_compression_sort, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 1332, 0, 1455, 0, 0)
OPTION(6, 1481 /* --bp-startup-sort= */, bp_startup_sort, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 1500, 0, 1577, 0, 0)
OPTION(6, 1593 /* --branch-to-branch */, branch_to_branch, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 1612, 0, 0, 0, 0)
OPTION(8, 1666 /* --Bshareable */, anonymous_34, Flag, INVALID, shared, 0, 0, static_cast<unsigned>(DefaultVis), 0, 1679, 0, 0, 0, 0)
OPTION(8, 1698 /* --Bstatic */, Bstatic, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 1708, 0, 0, 0, 0)
OPTION(8, 1745 /* --Bsymbolic-functions */, Bsymbolic_functions, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 1767, 0, 0, 0, 0)
OPTION(8, 1836 /* --Bsymbolic-non-weak-functions */, Bsymbolic_non_weak_functions, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 1867, 0, 0, 0, 0)
OPTION(8, 1947 /* --Bsymbolic-non-weak */, Bsymbolic_non_weak, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 1968, 0, 0, 0, 0)
OPTION(8, 2039 /* --Bsymbolic */, Bsymbolic, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 2051, 0, 0, 0, 0)
OPTION(8, 2111 /* --build-id= */, build_id, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 2123, 0, 2146, 0, 0)
OPTION(8, 2181 /* --build-id */, anonymous_0, Flag, INVALID, build_id, 2218, 0, static_cast<unsigned>(DefaultVis), 0, 2192, 0, 0, 0, 0)
OPTION(1, 2224 /* -b */, anonymous_20, Separate, INVALID, format, 0, 0, static_cast<unsigned>(DefaultVis), 0, 2227, 0, 0, 0, 0)
OPTION(8, 2246 /* --call-graph-ordering-file */, call_graph_ordering_file, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 2273, 0, 0, 0, 0)
OPTION(6, 2321 /* --call-graph-profile-sort= */, call_graph_profile_sort, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 2348, 0, 2443, 2464, 0)
OPTION(8, 2483 /* --call_shared */, anonymous_8, Flag, INVALID, Bdynamic, 0, 0, static_cast<unsigned>(DefaultVis), 0, 2497, 0, 0, 0, 0)
OPTION(6, 2518 /* --check-dynamic-relocations */, check_dynamic_relocations, Flag, INVALID, INVALID, 0, static_cast<unsigned>(HelpHidden), static_cast<unsigned>(DefaultVis), 0, 2546, 0, 0, 0, 0)
OPTION(8, 2611 /* --check-sections */, check_sections, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 2628, 0, 0, 0, 0)
OPTION(6, 2675 /* --chroot */, chroot, Separate, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(6, 2684 /* --cmse-implib */, cmse_implib, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 2698, 0, 0, 0, 0)
OPTION(6, 2762 /* --color-diagnostics= */, color_diagnostics, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 2783, 0, 2825, 0, 0)
OPTION(6, 2845 /* --color-diagnostics */, anonymous_2, Flag, INVALID, color_diagnostics, 2902, 0, static_cast<unsigned>(DefaultVis), 0, 2865, 0, 0, 0, 0)
OPTION(8, 2910 /* --compress-debug-sections */, compress_debug_sections, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 2936, 0, 2966, 0, 0)
OPTION(6, 2983 /* --compress-sections */, compress_sections, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 3003, 0, 3237, 0, 0)
OPTION(6, 3277 /* --cref */, cref, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 3284, 0, 0, 0, 0)
OPTION(6, 3358 /* --debug-names */, debug_names, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 3372, 0, 0, 0, 0)
OPTION(6, 3411 /* --default-script */, default_script, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 3428, 0, 0, 0, 0)
OPTION(8, 3488 /* --defsym */, defsym, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 3497, 0, 3519, 0, 0)
OPTION(8, 3536 /* --demangle */, demangle, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 3547, 0, 0, 0, 0)
OPTION(6, 3579 /* --dependency-file */, dependency_file, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 3597, 0, 3621, 0, 0)
OPTION(6, 3628 /* --dependent-libraries */, dependent_libraries, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 3650, 0, 0, 0, 0)
OPTION(8, 3714 /* --disable-new-dtags */, disable_new_dtags, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 3734, 0, 0, 0, 0)
OPTION(8, 3759 /* --disable-verify */, disable_verify, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(8, 3776 /* --discard-all */, discard_all, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 3790, 0, 0, 0, 0)
OPTION(8, 3815 /* --discard-locals */, discard_locals, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 3832, 0, 0, 0, 0)
OPTION(8, 3863 /* --discard-none */, discard_none, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 3878, 0, 0, 0, 0)
OPTION(8, 3915 /* --dn */, anonymous_10, Flag, INVALID, Bstatic, 0, 0, static_cast<unsigned>(DefaultVis), 0, 3920, 0, 0, 0, 0)
OPTION(1, 3940 /* -dT */, anonymous_6, Separate, INVALID, default_script, 0, 0, static_cast<unsigned>(DefaultVis), 0, 3944, 0, 0, 0, 0)
OPTION(8, 3971 /* --dynamic-linker */, dynamic_linker, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 3988, 0, 0, 0, 0)
OPTION(8, 4016 /* --dynamic-list */, dynamic_list, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 4031, 0, 3621, 0, 0)
OPTION(8, 4169 /* --dy */, anonymous_9, Flag, INVALID, Bdynamic, 0, 0, static_cast<unsigned>(DefaultVis), 0, 2497, 0, 0, 0, 0)
OPTION(1, 4174 /* -d */, anonymous_68, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(8, 4177 /* --EB */, eb, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 4182, 0, 0, 0, 0)
OPTION(8, 4228 /* --eh-frame-hdr */, eh_frame_hdr, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 4243, 0, 0, 0, 0)
OPTION(8, 4320 /* --EL */, el, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 4325, 0, 0, 0, 0)
OPTION(8, 4374 /* --emit-relocs */, emit_relocs, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 4388, 0, 0, 0, 0)
OPTION(8, 4419 /* --enable-new-dtags */, enable_new_dtags, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 4438, 0, 0, 0, 0)
OPTION(6, 4472 /* --enable-non-contiguous-regions */, enable_non_contiguous_regions, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 4504, 0, 0, 0, 0)
OPTION(8, 4591 /* --end-group */, end_group, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 4603, 0, 0, 0, 0)
OPTION(8, 4670 /* --end-lib */, end_lib, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 4680, 0, 0, 0, 0)
OPTION(8, 4768 /* --entry */, entry, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 4776, 0, 4803, 0, 0)
OPTION(6, 4811 /* --error-handling-script */, error_handling_script, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 4835, 0, 0, 0, 0)
OPTION(6, 4868 /* --error-limit */, error_limit, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 4882, 0, 0, 0, 0)
OPTION(8, 4946 /* --error-unresolved-symbols */, error_unresolved_symbols, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 4973, 0, 0, 0, 0)
OPTION(8, 5009 /* --exclude-libs */, exclude_libs, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 5024, 0, 0, 0, 0)
OPTION(6, 5071 /* --execute-only */, execute_only, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 5086, 0, 0, 0, 0)
OPTION(6, 5122 /* --export-dynamic-symbol-list */, export_dynamic_symbol_list, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 5151, 0, 5237, 0, 0)
OPTION(6, 5242 /* --export-dynamic-symbol */, export_dynamic_symbol, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 5266, 0, 5483, 0, 0)
OPTION(8, 5488 /* --export-dynamic */, export_dynamic, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 5505, 0, 0, 0, 0)
OPTION(1, 5545 /* -E */, anonymous_18, Flag, INVALID, export_dynamic, 0, 0, static_cast<unsigned>(DefaultVis), 0, 5548, 0, 0, 0, 0)
OPTION(1, 5575 /* -e */, anonymous_17, JoinedOrSeparate, INVALID, entry, 0, 0, static_cast<unsigned>(DefaultVis), 0, 5578, 0, 0, 0, 0)
OPTION(6, 5596 /* --fat-lto-objects */, fat_lto_objects, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 5614, 0, 0, 0, 0)
OPTION(8, 5710 /* --fatal-warnings */, fatal_warnings, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 5727, 0, 0, 0, 0)
OPTION(8, 5752 /* --filter */, filter, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 5761, 0, 0, 0, 0)
OPTION(8, 5803 /* --fini */, fini, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 5810, 0, 5839, 0, 0)
OPTION(8, 5848 /* --fix-cortex-a53-843419 */, fix_cortex_a53_843419, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 5872, 0, 0, 0, 0)
OPTION(8, 5922 /* --fix-cortex-a8 */, fix_cortex_a8, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 5938, 0, 0, 0, 0)
OPTION(6, 5983 /* --force-group-allocation */, force_group_allocation, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 6008, 0, 0, 0, 0)
OPTION(8, 6164 /* --format */, format, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 6173, 0, 6233, 0, 0)
OPTION(1, 6254 /* -F */, anonymous_19, Separate, INVALID, filter, 0, 0, static_cast<unsigned>(DefaultVis), 0, 6257, 0, 0, 0, 0)
OPTION(1, 6276 /* -f */, anonymous_7, Separate, INVALID, auxiliary, 0, 0, static_cast<unsigned>(DefaultVis), 0, 6279, 0, 0, 0, 0)
OPTION(8, 6301 /* --gc-sections */, gc_sections, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 6315, 0, 0, 0, 0)
OPTION(6, 6360 /* --gdb-index */, gdb_index, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 6372, 0, 0, 0, 0)
OPTION(6, 6400 /* --gnu-unique */, gnu_unique, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 6413, 0, 0, 0, 0)
OPTION(1, 6460 /* -G */, anonymous_83, JoinedOrSeparate, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(1, 6463 /* -g */, anonymous_69, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(8, 6466 /* --hash-style */, hash_style, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 6479, 0, 0, 0, 0)
OPTION(8, 6518 /* --help */, help, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 6525, 0, 0, 0, 0)
OPTION(1, 6543 /* -h */, anonymous_35, JoinedOrSeparate, INVALID, soname, 0, 0, static_cast<unsigned>(DefaultVis), 0, 6546, 0, 0, 0, 0)
OPTION(8, 6565 /* --icf=all */, icf_all, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 6575, 0, 0, 0, 0)
OPTION(8, 6605 /* --icf=none */, icf_none, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 6616, 0, 0, 0, 0)
OPTION(8, 6657 /* --icf=safe */, icf_safe, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 6668, 0, 0, 0, 0)
OPTION(6, 6703 /* --ignore-data-address-equality */, ignore_data_address_equality, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 6734, 0, 0, 0, 0)
OPTION(6, 6777 /* --ignore-function-address-equality */, ignore_function_address_equality, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 6812, 0, 0, 0, 0)
OPTION(6, 6860 /* --image-base */, image_base, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 6873, 0, 0, 0, 0)
OPTION(6, 6894 /* --in-implib */, in_implib, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 6906, 0, 3621, 0, 0)
OPTION(8, 7091 /* --init */, init, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 7098, 0, 5839, 0, 0)
OPTION(6, 7130 /* --irpgo-profile */, irpgo_profile, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 7146, 0, 0, 0, 0)
OPTION(8, 7208 /* --just-symbols */, just_symbols, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 7223, 0, 0, 0, 0)
OPTION(8, 7241 /* --keep-unique */, keep_unique, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 7255, 0, 0, 0, 0)
OPTION(8, 7290 /* --library-path= */, anonymous_24, Joined, INVALID, library_path, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(8, 7306 /* --library-path */, anonymous_23, Separate, INVALID, library_path, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(8, 7321 /* --library= */, anonymous_22, Joined, INVALID, library, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(8, 7332 /* --library */, anonymous_21, Separate, INVALID, library, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(6, 7342 /* --load-pass-plugin */, load_pass_plugins, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 7361, 0, 0, 0, 0)
OPTION(8, 7393 /* --long-plt */, anonymous_70, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(6, 7404 /* --lto-aa-pipeline= */, lto_aa_pipeline, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 7423, 0, 0, 0, 0)
OPTION(6, 7497 /* --lto-basic-block-address-map */, lto_basic_block_address_map, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 7527, 0, 0, 0, 0)
OPTION(6, 7564 /* --lto-basic-block-sections= */, lto_basic_block_sections, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 7592, 0, 0, 0, 0)
OPTION(6, 7628 /* --lto-CGO */, lto_CGO, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 7638, 0, 7673, 0, 0)
OPTION(6, 7687 /* --lto-cs-profile-file= */, lto_cs_profile_file, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 7710, 0, 0, 0, 0)
OPTION(6, 7746 /* --lto-cs-profile-generate */, lto_cs_profile_generate, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 7772, 0, 0, 0, 0)
OPTION(6, 7818 /* --lto-debug-pass-manager */, lto_debug_pass_manager, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 7843, 0, 0, 0, 0)
OPTION(6, 7866 /* --lto-emit-asm */, lto_emit_asm, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 7881, 0, 0, 0, 0)
OPTION(6, 7900 /* --lto-emit-llvm */, lto_emit_llvm, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 7916, 0, 0, 0, 0)
OPTION(6, 7937 /* --lto-known-safe-vtables */, lto_known_safe_vtables, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 7962, 0, 0, 0, 0)
OPTION(6, 8070 /* --lto-newpm-passes= */, lto_newpm_passes, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 8090, 0, 0, 0, 0)
OPTION(6, 8115 /* --lto-obj-path= */, lto_obj_path_eq, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(6, 8131 /* --lto-O */, lto_O, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 8139, 0, 8166, 0, 0)
OPTION(6, 8178 /* --lto-partitions= */, lto_partitions, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 8196, 0, 0, 0, 0)
OPTION(6, 8229 /* --lto-pgo-warn-mismatch */, lto_pgo_warn_mismatch, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 8253, 0, 0, 0, 0)
OPTION(6, 8307 /* --lto-sample-profile= */, lto_sample_profile, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 8329, 0, 0, 0, 0)
OPTION(6, 8354 /* --lto-unique-basic-block-section-names */, lto_unique_basic_block_section_names, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 8393, 0, 0, 0, 0)
OPTION(6, 8448 /* --lto-validate-all-vtables-have-type-infos */, lto_validate_all_vtables_have_type_infos, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 8491, 0, 0, 0, 0)
OPTION(6, 8546 /* --lto-whole-program-visibility */, lto_whole_program_visibility, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 8577, 0, 0, 0, 0)
OPTION(6, 8632 /* --lto= */, lto, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 8639, 0, 8655, 0, 0)
OPTION(1, 8667 /* -L */, library_path, JoinedOrSeparate, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 8670, 0, 8707, 0, 0)
OPTION(1, 8713 /* -l */, library, JoinedOrSeparate, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 8716, 0, 8745, 0, 0)
OPTION(8, 8755 /* --Map */, Map, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 8761, 0, 0, 0, 0)
OPTION(8, 8800 /* --merge-exidx-entries */, merge_exidx_entries, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 8822, 0, 0, 0, 0)
OPTION(8, 8866 /* --mips-got-size */, mips_got_size, SeparateOrEq, INVALID, INVALID, 0, static_cast<unsigned>(HelpHidden), static_cast<unsigned>(DefaultVis), 0, 8882, 0, 0, 0, 0)
OPTION(8, 8933 /* --mllvm */, mllvm, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 8941, 0, 0, 0, 0)
OPTION(6, 9001 /* --mmap-output-file */, mmap_output_file, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 9020, 0, 0, 0, 0)
OPTION(1, 9063 /* -M */, anonymous_30, Flag, INVALID, print_map, 0, 0, static_cast<unsigned>(DefaultVis), 0, 9066, 0, 0, 0, 0)
OPTION(1, 9088 /* -m */, m, JoinedOrSeparate, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 9091, 0, 0, 0, 0)
OPTION(8, 9112 /* --nmagic */, nmagic, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 9121, 0, 9180, 0, 0)
OPTION(6, 9188 /* --no-add-needed */, anonymous_71, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(8, 9204 /* --no-allow-multiple-definition */, no_allow_multiple_definition, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 9235, 0, 0, 0, 0)
OPTION(8, 9279 /* --no-allow-shlib-undefined */, no_allow_shlib_undefined, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 9306, 0, 0, 0, 0)
OPTION(6, 9398 /* --no-android-memtag-note */, no_android_memtag_note, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 9423, 0, 0, 0, 0)
OPTION(6, 9425 /* --no-apply-dynamic-relocs */, no_apply_dynamic_relocs, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 9451, 0, 0, 0, 0)
OPTION(8, 9515 /* --no-as-needed */, no_as_needed, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 9530, 0, 0, 0, 0)
OPTION(6, 9582 /* --no-bp-compression-sort-startup-functions */, no_bp_compression_sort_startup_functions, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 9423, 0, 0, 0, 0)
OPTION(6, 9625 /* --no-branch-to-branch */, no_branch_to_branch, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 9647, 0, 0, 0, 0)
OPTION(6, 9710 /* --no-call-graph-profile-sort */, anonymous_1, Flag, INVALID, call_graph_profile_sort, 9739, static_cast<unsigned>(HelpHidden), static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(6, 9745 /* --no-check-dynamic-relocations */, no_check_dynamic_relocations, Flag, INVALID, INVALID, 0, static_cast<unsigned>(HelpHidden), static_cast<unsigned>(DefaultVis), 0, 9776, 0, 0, 0, 0)
OPTION(8, 9848 /* --no-check-sections */, no_check_sections, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 9868, 0, 0, 0, 0)
OPTION(6, 9912 /* --no-color-diagnostics */, anonymous_3, Flag, INVALID, color_diagnostics, 9971, 0, static_cast<unsigned>(DefaultVis), 0, 9935, 0, 0, 0, 0)
OPTION(8, 9978 /* --no-copy-dt-needed-entries */, anonymous_72, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(8, 10006 /* --no-ctors-in-init-array */, anonymous_73, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(6, 10031 /* --no-debug-names */, no_debug_names, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 10048, 0, 0, 0, 0)
OPTION(8, 10104 /* --no-demangle */, no_demangle, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 10118, 0, 0, 0, 0)
OPTION(6, 10147 /* --no-dependent-libraries */, no_dependent_libraries, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 10172, 0, 0, 0, 0)
OPTION(8, 10225 /* --no-dynamic-linker */, no_dynamic_linker, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 10245, 0, 0, 0, 0)
OPTION(8, 10279 /* --no-eh-frame-hdr */, no_eh_frame_hdr, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 10297, 0, 0, 0, 0)
OPTION(6, 10333 /* --no-execute-only */, no_execute_only, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 10351, 0, 0, 0, 0)
OPTION(8, 10395 /* --no-export-dynamic */, no_export_dynamic, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 10415, 0, 0, 0, 0)
OPTION(6, 10472 /* --no-fat-lto-objects */, no_fat_lto_objects, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 10493, 0, 0, 0, 0)
OPTION(8, 10561 /* --no-fatal-warnings */, no_fatal_warnings, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 10581, 0, 0, 0, 0)
OPTION(8, 10623 /* --no-gc-sections */, no_gc_sections, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 10640, 0, 0, 0, 0)
OPTION(6, 10696 /* --no-gdb-index */, no_gdb_index, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 10711, 0, 0, 0, 0)
OPTION(6, 10756 /* --no-gnu-unique */, no_gnu_unique, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 10772, 0, 0, 0, 0)
OPTION(8, 10810 /* --no-keep-memory */, anonymous_74, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(6, 10827 /* --no-lto-basic-block-address-map */, no_lto_basic_block_address_map, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 10860, 0, 0, 0, 0)
OPTION(6, 10914 /* --no-lto-pgo-warn-mismatch */, no_lto_pgo_warn_mismatch, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 10941, 0, 0, 0, 0)
OPTION(6, 10986 /* --no-lto-unique-basic-block-section-names */, no_lto_unique_basic_block_section_names, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 11028, 0, 0, 0, 0)
OPTION(6, 11100 /* --no-lto-validate-all-vtables-have-type-infos */, no_lto_validate_all_vtables_have_type_infos, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 11146, 0, 0, 0, 0)
OPTION(6, 11208 /* --no-lto-whole-program-visibility */, no_lto_whole_program_visibility, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 11242, 0, 0, 0, 0)
OPTION(8, 11307 /* --no-merge-exidx-entries */, no_merge_exidx_entries, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 11332, 0, 0, 0, 0)
OPTION(6, 11367 /* --no-mmap-output-file */, no_mmap_output_file, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 11389, 0, 0, 0, 0)
OPTION(8, 11429 /* --no-nmagic */, no_nmagic, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 11441, 0, 9180, 0, 0)
OPTION(8, 11471 /* --no-omagic */, no_omagic, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 11483, 0, 9180, 0, 0)
OPTION(6, 11563 /* --no-optimize-bb-jumps */, no_optimize_bb_jumps, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 11586, 0, 0, 0, 0)
OPTION(6, 11662 /* --no-pcrel-optimize */, no_pcrel_optimize, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 11682, 0, 0, 0, 0)
OPTION(8, 11728 /* --no-pie */, no_pie, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 11737, 0, 0, 0, 0)
OPTION(6, 11795 /* --no-power10-stubs */, no_power10_stubs, Flag, INVALID, power10_stubs_eq, 11843, 0, static_cast<unsigned>(DefaultVis), 0, 11814, 0, 0, 0, 0)
OPTION(8, 11847 /* --no-print-gc-sections */, no_print_gc_sections, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 11870, 0, 0, 0, 0)
OPTION(8, 11916 /* --no-print-icf-sections */, no_print_icf_sections, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 11940, 0, 0, 0, 0)
OPTION(6, 11988 /* --no-relax-gp */, no_relax_gp, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 12002, 0, 0, 0, 0)
OPTION(6, 12046 /* --no-relax */, no_relax, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 12057, 0, 0, 0, 0)
OPTION(6, 12093 /* --no-rosegment */, no_rosegment, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 12108, 0, 0, 0, 0)
OPTION(6, 12174 /* --no-toc-optimize */, no_toc_optimize, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 12192, 0, 0, 0, 0)
OPTION(8, 12238 /* --no-undefined-version */, no_undefined_version, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 12261, 0, 0, 0, 0)
OPTION(8, 12313 /* --no-undefined */, no_undefined, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 12328, 0, 0, 0, 0)
OPTION(6, 12402 /* --no-use-android-relr-tags */, no_use_android_relr_tags, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 12429, 0, 0, 0, 0)
OPTION(6, 12468 /* --no-warn-backrefs */, no_warn_backrefs, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 12487, 0, 0, 0, 0)
OPTION(8, 12569 /* --no-warn-common */, no_warn_common, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 12586, 0, 0, 0, 0)
OPTION(6, 12639 /* --no-warn-ifunc-textrel */, no_warn_ifunc_textrel, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 12663, 0, 0, 0, 0)
OPTION(8, 12733 /* --no-warn-mismatch */, no_warn_mismatch, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 12752, 0, 0, 0, 0)
OPTION(6, 12802 /* --no-warn-symbol-ordering */, no_warn_symbol_ordering, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 12828, 0, 0, 0, 0)
OPTION(6, 12885 /* --no-warnings */, no_warnings, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 12899, 0, 0, 0, 0)
OPTION(8, 12945 /* --no-whole-archive */, no_whole_archive, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 12964, 0, 0, 0, 0)
OPTION(6, 13027 /* --no-xosegment */, no_xosegment, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 13042, 0, 0, 0, 0)
OPTION(8, 13106 /* --noinhibit-exec */, noinhibit_exec, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 13123, 0, 0, 0, 0)
OPTION(8, 13185 /* --non_shared */, anonymous_11, Flag, INVALID, Bstatic, 0, 0, static_cast<unsigned>(DefaultVis), 0, 3920, 0, 0, 0, 0)
OPTION(8, 13198 /* --nostdlib */, nostdlib, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 13209, 0, 0, 0, 0)
OPTION(1, 13263 /* -N */, anonymous_26, Flag, INVALID, omagic, 0, 0, static_cast<unsigned>(DefaultVis), 0, 13266, 0, 0, 0, 0)
OPTION(1, 13285 /* -n */, anonymous_25, Flag, INVALID, nmagic, 0, 0, static_cast<unsigned>(DefaultVis), 0, 13288, 0, 0, 0, 0)
OPTION(6, 13307 /* --oformat */, oformat, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 13317, 0, 13370, 0, 0)
OPTION(6, 13383 /* --omagic */, omagic, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 13392, 0, 9180, 0, 0)
OPTION(6, 13510 /* --opt-remarks-filename */, opt_remarks_filename, Separate, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 13533, 0, 0, 0, 0)
OPTION(6, 13575 /* --opt-remarks-format */, opt_remarks_format, Separate, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 13596, 0, 0, 0, 0)
OPTION(6, 13652 /* --opt-remarks-hotness-threshold */, opt_remarks_hotness_threshold, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 13684, 0, 13812, 0, 0)
OPTION(6, 13820 /* --opt-remarks-passes */, opt_remarks_passes, Separate, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 13841, 0, 0, 0, 0)
OPTION(6, 13908 /* --opt-remarks-with-hotness */, opt_remarks_with_hotness, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 13935, 0, 0, 0, 0)
OPTION(6, 13996 /* --optimize-bb-jumps */, optimize_bb_jumps, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 14016, 0, 0, 0, 0)
OPTION(8, 14071 /* --orphan-handling */, orphan_handling, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 14089, 0, 0, 0, 0)
OPTION(6, 14153 /* --out-implib */, out_implib, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 14166, 0, 3621, 0, 0)
OPTION(6, 14264 /* --output= */, anonymous_27, Joined, INVALID, o, 0, 0, static_cast<unsigned>(DefaultVis), 0, 14274, 0, 0, 0, 0)
OPTION(6, 14287 /* --output */, anonymous_28, Separate, INVALID, o, 0, 0, static_cast<unsigned>(DefaultVis), 0, 14274, 0, 0, 0, 0)
OPTION(1, 14296 /* -O */, O, JoinedOrSeparate, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 14299, 0, 0, 0, 0)
OPTION(1, 14325 /* -o */, o, JoinedOrSeparate, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 14328, 0, 14357, 0, 0)
OPTION(6, 14364 /* --pack-dyn-relocs */, pack_dyn_relocs, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 14382, 0, 14427, 0, 0)
OPTION(6, 14460 /* --package-metadata= */, package_metadata, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 14480, 0, 0, 0, 0)
OPTION(6, 14539 /* --pass-plugin-arg */, pass_plugin_arg, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 14557, 0, 14602, 0, 0)
OPTION(6, 14617 /* --pcrel-optimize */, pcrel_optimize, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 14634, 0, 0, 0, 0)
OPTION(8, 14689 /* --pic-executable */, anonymous_29, Flag, INVALID, pie, 0, 0, static_cast<unsigned>(DefaultVis), 0, 14706, 0, 0, 0, 0)
OPTION(8, 14722 /* --pic-veneer */, pic_veneer, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 14735, 0, 0, 0, 0)
OPTION(8, 14789 /* --pie */, pie, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 14795, 0, 0, 0, 0)
OPTION(8, 14836 /* --plugin-opt=-fresolution= */, anonymous_66, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(8, 14863 /* --plugin-opt=-pass-through= */, anonymous_67, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(8, 14891 /* --plugin-opt=- */, plugin_opt_eq_minus, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 14906, 0, 0, 0, 0)
OPTION(8, 14964 /* --plugin-opt=cs-profile-generate */, anonymous_49, Flag, INVALID, lto_cs_profile_generate, 0, 0, static_cast<unsigned>(DefaultVis), 0, 14997, 0, 0, 0, 0)
OPTION(8, 15033 /* --plugin-opt=cs-profile-path= */, anonymous_50, Joined, INVALID, lto_cs_profile_file, 0, 0, static_cast<unsigned>(DefaultVis), 0, 15063, 0, 0, 0, 0)
OPTION(8, 15095 /* --plugin-opt=debug-pass-manager */, anonymous_45, Flag, INVALID, lto_debug_pass_manager, 0, 0, static_cast<unsigned>(DefaultVis), 0, 15127, 0, 0, 0, 0)
OPTION(8, 15162 /* --plugin-opt=disable-verify */, anonymous_46, Flag, INVALID, disable_verify, 0, 0, static_cast<unsigned>(DefaultVis), 0, 15190, 0, 0, 0, 0)
OPTION(8, 15217 /* --plugin-opt=dwo_dir= */, plugin_opt_dwo_dir_eq, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 15239, 0, 0, 0, 0)
OPTION(8, 15305 /* --plugin-opt=emit-asm */, plugin_opt_emit_asm, Flag, INVALID, lto_emit_asm, 0, 0, static_cast<unsigned>(DefaultVis), 0, 15327, 0, 0, 0, 0)
OPTION(8, 15352 /* --plugin-opt=emit-llvm */, plugin_opt_emit_llvm, Flag, INVALID, lto_emit_llvm, 0, 0, static_cast<unsigned>(DefaultVis), 0, 15375, 0, 0, 0, 0)
OPTION(8, 15401 /* --plugin-opt=jobs= */, anonymous_47, Joined, INVALID, thinlto_jobs_eq, 0, 0, static_cast<unsigned>(DefaultVis), 0, 15420, 0, 0, 0, 0)
OPTION(8, 15446 /* --plugin-opt=lto-partitions= */, anonymous_48, Joined, INVALID, lto_partitions, 0, 0, static_cast<unsigned>(DefaultVis), 0, 15475, 0, 0, 0, 0)
OPTION(8, 15502 /* --plugin-opt=mcpu= */, plugin_opt_mcpu_eq, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(8, 15521 /* --plugin-opt=obj-path= */, anonymous_51, Joined, INVALID, lto_obj_path_eq, 0, 0, static_cast<unsigned>(DefaultVis), 0, 15544, 0, 0, 0, 0)
OPTION(8, 15570 /* --plugin-opt=opt-remarks-filename= */, anonymous_52, Joined, INVALID, opt_remarks_filename, 0, 0, static_cast<unsigned>(DefaultVis), 0, 15605, 0, 0, 0, 0)
OPTION(8, 15638 /* --plugin-opt=opt-remarks-format= */, anonymous_54, Joined, INVALID, opt_remarks_format, 0, 0, static_cast<unsigned>(DefaultVis), 0, 15671, 0, 0, 0, 0)
OPTION(8, 15702 /* --plugin-opt=opt-remarks-hotness-threshold= */, anonymous_56, Joined, INVALID, opt_remarks_hotness_threshold, 0, 0, static_cast<unsigned>(DefaultVis), 0, 15746, 0, 0, 0, 0)
OPTION(8, 15788 /* --plugin-opt=opt-remarks-passes= */, anonymous_53, Joined, INVALID, opt_remarks_passes, 0, 0, static_cast<unsigned>(DefaultVis), 0, 15821, 0, 0, 0, 0)
OPTION(8, 15852 /* --plugin-opt=opt-remarks-with-hotness */, anonymous_55, Flag, INVALID, opt_remarks_with_hotness, 0, 0, static_cast<unsigned>(DefaultVis), 0, 15890, 0, 0, 0, 0)
OPTION(8, 15927 /* --plugin-opt=O */, anonymous_44, Joined, INVALID, lto_O, 0, 0, static_cast<unsigned>(DefaultVis), 0, 15942, 0, 0, 0, 0)
OPTION(8, 15960 /* --plugin-opt=sample-profile= */, anonymous_57, Joined, INVALID, lto_sample_profile, 0, 0, static_cast<unsigned>(DefaultVis), 0, 15989, 0, 0, 0, 0)
OPTION(8, 16020 /* --plugin-opt=save-temps */, anonymous_58, Flag, INVALID, save_temps, 0, 0, static_cast<unsigned>(DefaultVis), 0, 16044, 0, 0, 0, 0)
OPTION(8, 16067 /* --plugin-opt=stats-file= */, plugin_opt_stats_file, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 16092, 0, 0, 0, 0)
OPTION(8, 16128 /* --plugin-opt=thinlto-emit-imports-files */, anonymous_60, Flag, INVALID, thinlto_emit_imports_files, 0, 0, static_cast<unsigned>(DefaultVis), 0, 16168, 0, 0, 0, 0)
OPTION(8, 16207 /* --plugin-opt=thinlto-index-only= */, anonymous_62, Joined, INVALID, thinlto_index_only_eq, 0, 0, static_cast<unsigned>(DefaultVis), 0, 16240, 0, 0, 0, 0)
OPTION(8, 16272 /* --plugin-opt=thinlto-index-only */, anonymous_61, Flag, INVALID, thinlto_index_only, 0, 0, static_cast<unsigned>(DefaultVis), 0, 16304, 0, 0, 0, 0)
OPTION(8, 16335 /* --plugin-opt=thinlto-object-suffix-replace= */, anonymous_63, Joined, INVALID, thinlto_object_suffix_replace_eq, 0, 0, static_cast<unsigned>(DefaultVis), 0, 16379, 0, 0, 0, 0)
OPTION(8, 16422 /* --plugin-opt=thinlto-prefix-replace= */, anonymous_64, Joined, INVALID, thinlto_prefix_replace_eq, 0, 0, static_cast<unsigned>(DefaultVis), 0, 16459, 0, 0, 0, 0)
OPTION(8, 16495 /* --plugin-opt=thinlto */, anonymous_65, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(8, 16516 /* --plugin-opt=time-trace= */, anonymous_59, Joined, INVALID, time_trace_eq, 0, 0, static_cast<unsigned>(DefaultVis), 0, 16541, 0, 0, 0, 0)
OPTION(8, 16565 /* --plugin-opt= */, plugin_opt_eq, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(8, 16579 /* --plugin */, plugin, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 16588, 0, 0, 0, 0)
OPTION(8, 16631 /* --pop-state */, pop_state, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 16643, 0, 0, 0, 0)
OPTION(6, 16684 /* --power10-stubs= */, power10_stubs_eq, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 16701, 0, 16877, 0, 0)
OPTION(6, 16884 /* --power10-stubs */, power10_stubs, Flag, INVALID, power10_stubs_eq, 16931, 0, static_cast<unsigned>(DefaultVis), 0, 16900, 0, 0, 0, 0)
OPTION(8, 16936 /* --print-archive-stats= */, print_archive_stats, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 16959, 0, 0, 0, 0)
OPTION(6, 17081 /* --print-gc-sections= */, print_gc_sections_eq, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 17102, 0, 3621, 0, 0)
OPTION(8, 17141 /* --print-gc-sections */, print_gc_sections, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 17161, 0, 0, 0, 0)
OPTION(8, 17190 /* --print-icf-sections */, print_icf_sections, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 17211, 0, 0, 0, 0)
OPTION(8, 17242 /* --print-map */, print_map, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 17254, 0, 0, 0, 0)
OPTION(8, 17294 /* --print-memory-usage */, print_memory_usage, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 17315, 0, 0, 0, 0)
OPTION(8, 17342 /* --print-symbol-order */, print_symbol_order, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 17363, 0, 0, 0, 0)
OPTION(8, 17448 /* --push-state */, push_state, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 17461, 0, 0, 0, 0)
OPTION(1, 17528 /* -q */, anonymous_15, Flag, INVALID, emit_relocs, 0, 0, static_cast<unsigned>(DefaultVis), 0, 17531, 0, 0, 0, 0)
OPTION(6, 17555 /* --randomize-section-padding= */, randomize_section_padding, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 17584, 0, 0, 0, 0)
OPTION(6, 17681 /* --relax-gp */, relax_gp, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 17692, 0, 0, 0, 0)
OPTION(6, 17725 /* --relax */, relax, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 17733, 0, 0, 0, 0)
OPTION(8, 17791 /* --relocatable */, relocatable, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 17805, 0, 0, 0, 0)
OPTION(6, 17836 /* --remap-inputs-file= */, remap_inputs_file, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 17857, 0, 3621, 0, 0)
OPTION(6, 17957 /* --remap-inputs */, remap_inputs, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 17972, 0, 18024, 0, 0)
OPTION(6, 18046 /* --reproduce */, reproduce, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 18058, 0, 0, 0, 0)
OPTION(8, 18121 /* --retain-symbols-file */, retain_symbols_file, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 18143, 0, 3621, 0, 0)
OPTION(6, 18186 /* --rosegment */, rosegment, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 18198, 0, 0, 0, 0)
OPTION(8, 18267 /* --rpath-link= */, anonymous_76, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(8, 18281 /* --rpath-link */, anonymous_75, Separate, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(8, 18294 /* --rpath */, rpath, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 18302, 0, 0, 0, 0)
OPTION(6, 18333 /* --rsp-quoting */, rsp_quoting, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 18347, 0, 18380, 0, 0)
OPTION(1, 18396 /* -R */, anonymous_32, JoinedOrSeparate, INVALID, rpath, 0, 0, static_cast<unsigned>(DefaultVis), 0, 18399, 0, 0, 0, 0)
OPTION(1, 18417 /* -r */, anonymous_31, Flag, INVALID, relocatable, 0, 0, static_cast<unsigned>(DefaultVis), 0, 18420, 0, 0, 0, 0)
OPTION(6, 18444 /* --save-temps= */, save_temps_eq, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 18458, 0, 0, 18507, 0)
OPTION(8, 18589 /* --save-temps */, save_temps, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 18602, 0, 0, 0, 0)
OPTION(8, 18644 /* --script */, script, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 18653, 0, 0, 0, 0)
OPTION(8, 18672 /* --section-start */, section_start, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 18688, 0, 18711, 0, 0)
OPTION(8, 18721 /* --secure-plt */, anonymous_77, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(8, 18734 /* --shared */, shared, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 18743, 0, 0, 0, 0)
OPTION(6, 18765 /* --shuffle-sections */, shuffle_sections, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 18784, 0, 18932, 0, 0)
OPTION(8, 18954 /* --soname */, soname, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 18963, 0, 0, 0, 0)
OPTION(8, 18977 /* --sort-common */, anonymous_78, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(8, 18991 /* --sort-section */, sort_section, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 19006, 0, 0, 0, 0)
OPTION(8, 19064 /* --split-stack-adjust-size */, split_stack_adjust_size, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 19090, 0, 13812, 0, 0)
OPTION(8, 19184 /* --start-group */, start_group, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 4603, 0, 0, 0, 0)
OPTION(8, 19198 /* --start-lib */, start_lib, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 19210, 0, 0, 0, 0)
OPTION(8, 19300 /* --static */, anonymous_12, Flag, INVALID, Bstatic, 0, 0, static_cast<unsigned>(DefaultVis), 0, 3920, 0, 0, 0, 0)
OPTION(8, 19309 /* --stats */, anonymous_79, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(8, 19317 /* --strip-all */, strip_all, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 19329, 0, 0, 0, 0)
OPTION(8, 19370 /* --strip-debug */, strip_debug, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 19384, 0, 0, 0, 0)
OPTION(6, 19412 /* --symbol-ordering-file */, symbol_ordering_file, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 19435, 0, 0, 0, 0)
OPTION(8, 19515 /* --sysroot */, sysroot, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 19525, 0, 0, 0, 0)
OPTION(1, 19545 /* -S */, anonymous_38, Flag, INVALID, strip_debug, 0, 0, static_cast<unsigned>(DefaultVis), 0, 19548, 0, 0, 0, 0)
OPTION(1, 19572 /* -s */, anonymous_37, Flag, INVALID, strip_all, 0, 0, static_cast<unsigned>(DefaultVis), 0, 19575, 0, 0, 0, 0)
OPTION(8, 19597 /* --target1-abs */, target1_abs, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 19611, 0, 0, 0, 0)
OPTION(8, 19660 /* --target1-rel */, target1_rel, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 19674, 0, 0, 0, 0)
OPTION(8, 19713 /* --target2 */, target2, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 19723, 0, 19802, 0, 0)
OPTION(8, 19809 /* --Tbss */, Tbss, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 19816, 0, 0, 0, 0)
OPTION(8, 19869 /* --Tdata */, Tdata, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 19877, 0, 0, 0, 0)
OPTION(6, 19931 /* --thinlto-cache-dir= */, thinlto_cache_dir, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 19952, 0, 0, 0, 0)
OPTION(6, 19997 /* --thinlto-cache-policy */, thinlto_cache_policy, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 20020, 0, 0, 0, 0)
OPTION(6, 20057 /* --thinlto-distributor-arg */, thinlto_distributor_arg, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 20083, 0, 0, 0, 0)
OPTION(6, 20128 /* --thinlto-distributor= */, thinlto_distributor_eq, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 20151, 0, 0, 0, 0)
OPTION(6, 20267 /* --thinlto-emit-imports-files */, thinlto_emit_imports_files, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(6, 20296 /* --thinlto-emit-index-files */, thinlto_emit_index_files, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(6, 20323 /* --thinlto-index-only= */, thinlto_index_only_eq, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(6, 20345 /* --thinlto-index-only */, thinlto_index_only, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(6, 20366 /* --thinlto-jobs= */, thinlto_jobs_eq, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 20382, 0, 0, 0, 0)
OPTION(6, 20428 /* --thinlto-object-suffix-replace= */, thinlto_object_suffix_replace_eq, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(6, 20461 /* --thinlto-prefix-replace= */, thinlto_prefix_replace_eq, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(6, 20487 /* --thinlto-remote-compiler-arg */, thinlto_remote_compiler_arg, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 20517, 0, 0, 0, 0)
OPTION(6, 20605 /* --thinlto-remote-compiler-prepend-arg */, thinlto_remote_compiler_prepend_arg, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 20643, 0, 0, 0, 0)
OPTION(6, 20739 /* --thinlto-remote-compiler= */, thinlto_remote_compiler_eq, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 20766, 0, 0, 0, 0)
OPTION(6, 20846 /* --thinlto-single-module= */, thinlto_single_module_eq, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 20871, 0, 0, 0, 0)
OPTION(6, 20942 /* --threads */, threads, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 20952, 0, 0, 0, 0)
OPTION(6, 21052 /* --time-trace-granularity */, time_trace_granularity, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 21077, 0, 0, 0, 0)
OPTION(6, 21144 /* --time-trace= */, time_trace_eq, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 21158, 0, 3621, 0, 0)
OPTION(6, 21186 /* --time-trace */, anonymous_5, Flag, INVALID, time_trace_eq, 0, 0, static_cast<unsigned>(DefaultVis), 0, 21199, 0, 0, 0, 0)
OPTION(6, 21240 /* --toc-optimize */, toc_optimize, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 21255, 0, 0, 0, 0)
OPTION(8, 21310 /* --trace-symbol */, trace_symbol, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 21325, 0, 0, 0, 0)
OPTION(8, 21353 /* --trace */, trace, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 21361, 0, 0, 0, 0)
OPTION(3, 21396 /* -Ttext-segment= */, anonymous_40, Joined, INVALID, Ttext_segment, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(3, 21412 /* -Ttext-segment */, Ttext_segment, Separate, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(8, 21427 /* --Ttext */, Ttext, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 21435, 0, 0, 0, 0)
OPTION(1, 21489 /* -T */, anonymous_33, JoinedOrSeparate, INVALID, script, 0, 0, static_cast<unsigned>(DefaultVis), 0, 21492, 0, 0, 0, 0)
OPTION(1, 21511 /* -t */, anonymous_39, Flag, INVALID, trace, 0, 0, static_cast<unsigned>(DefaultVis), 0, 21514, 0, 0, 0, 0)
OPTION(6, 21532 /* --undefined-glob */, undefined_glob, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 21549, 0, 21587, 0, 0)
OPTION(8, 21597 /* --undefined-version */, undefined_version, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 21617, 0, 0, 0, 0)
OPTION(8, 21678 /* --undefined */, undefined, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 21549, 0, 5839, 0, 0)
OPTION(8, 21690 /* --unique */, unique, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 21699, 0, 0, 0, 0)
OPTION(8, 21764 /* --unresolved-symbols */, unresolved_symbols, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 21785, 0, 0, 0, 0)
OPTION(6, 21828 /* --use-android-relr-tags */, use_android_relr_tags, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 21852, 0, 0, 0, 0)
OPTION(1, 21928 /* -u */, anonymous_42, JoinedOrSeparate, INVALID, undefined, 0, 0, static_cast<unsigned>(DefaultVis), 0, 21931, 0, 0, 0, 0)
OPTION(6, 21953 /* --verbose-bp-section-orderer */, verbose_bp_section_orderer, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 21982, 0, 0, 0, 0)
OPTION(8, 22025 /* --verbose */, verbose, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 22035, 0, 0, 0, 0)
OPTION(8, 22048 /* --version-script */, version_script, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 22065, 0, 0, 0, 0)
OPTION(8, 22087 /* --version */, version, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 22097, 0, 0, 0, 0)
OPTION(6, 22133 /* --vs-diagnostics */, visual_studio_diagnostics_format, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 22150, 0, 0, 0, 0)
OPTION(1, 22201 /* -V */, anonymous_43, Flag, INVALID, v, 0, 0, static_cast<unsigned>(DefaultVis), 0, 22204, 0, 0, 0, 0)
OPTION(1, 22217 /* -v */, v, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 22220, 0, 0, 0, 0)
OPTION(6, 22247 /* --warn-backrefs-exclude */, warn_backrefs_exclude, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 22271, 0, 22382, 0, 0)
OPTION(6, 22389 /* --warn-backrefs */, warn_backrefs, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 22405, 0, 0, 0, 0)
OPTION(8, 22470 /* --warn-common */, warn_common, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 22484, 0, 0, 0, 0)
OPTION(8, 22520 /* --warn-execstack */, anonymous_80, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(6, 22537 /* --warn-ifunc-textrel */, warn_ifunc_textrel, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 22558, 0, 0, 0, 0)
OPTION(8, 22611 /* --warn-once */, anonymous_81, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(8, 22623 /* --warn-shared-textrel */, anonymous_82, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 0, 0, 0, 0, 0)
OPTION(6, 22645 /* --warn-symbol-ordering */, warn_symbol_ordering, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 22668, 0, 0, 0, 0)
OPTION(8, 22728 /* --warn-unresolved-symbols */, warn_unresolved_symbols, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 22754, 0, 0, 0, 0)
OPTION(8, 22792 /* --whole-archive */, whole_archive, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 22808, 0, 0, 0, 0)
OPTION(6, 22854 /* --why-extract= */, why_extract, Joined, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 22869, 0, 0, 0, 0)
OPTION(6, 22925 /* --why-live */, why_live, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 22936, 0, 22382, 0, 0)
OPTION(8, 23027 /* --wrap */, wrap, SeparateOrEq, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 23034, 0, 5839, 0, 0)
OPTION(1, 23117 /* -w */, anonymous_4, Flag, INVALID, no_warnings, 0, 0, static_cast<unsigned>(DefaultVis), 0, 23120, 0, 0, 0, 0)
OPTION(6, 23144 /* --xosegment */, xosegment, Flag, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 23156, 0, 0, 0, 0)
OPTION(1, 23203 /* -X */, anonymous_14, Flag, INVALID, discard_locals, 0, 0, static_cast<unsigned>(DefaultVis), 0, 23206, 0, 0, 0, 0)
OPTION(1, 23233 /* -x */, anonymous_13, Flag, INVALID, discard_all, 0, 0, static_cast<unsigned>(DefaultVis), 0, 23236, 0, 0, 0, 0)
OPTION(1, 23260 /* -y */, anonymous_41, JoinedOrSeparate, INVALID, trace_symbol, 0, 0, static_cast<unsigned>(DefaultVis), 0, 23263, 0, 0, 0, 0)
OPTION(1, 23288 /* -z */, z, JoinedOrSeparate, INVALID, INVALID, 0, 0, static_cast<unsigned>(DefaultVis), 0, 23291, 0, 23316, 0, 0)
#endif // OPTION

#ifdef SIMPLE_ENUM_VALUE_TABLE

struct SimpleEnumValue {
  const char *Name;
  unsigned Value;
};

struct SimpleEnumValueTable {
  const SimpleEnumValue *Table;
  unsigned Size;
};
static const SimpleEnumValueTable SimpleEnumValueTables[] = {};
static const unsigned SimpleEnumValueTablesSize = std::size(SimpleEnumValueTables);
#endif // SIMPLE_ENUM_VALUE_TABLE
