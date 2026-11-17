#!/usr/bin/env python3
# Run llvm-project's lld/test/ELF lit tests against picolld's ld.lld.
#
# The tests need an llvm-project checkout (matching the commit picolld was
# extracted from) and an LLVM build providing FileCheck, llvm-mc, llvm-readelf,
# etc. (e.g. `ninja lld-test-depends`).
#
#   utils/check-lld-elf.py --llvm-project ~/llvm-project \
#       --llvm-bin ~/llvm-build/bin [--ld-lld out/bin/ld.lld] [lit args...]
#
# Extra arguments are passed to lit; the default test path is lld/test/ELF.

import argparse
import os
import subprocess
import sys

LLD_NAMES = {"lld", "ld.lld", "ld64.lld", "lld-link", "wasm-ld"}

def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ap = argparse.ArgumentParser()
    ap.add_argument("--llvm-project", required=True)
    ap.add_argument("--llvm-bin", required=True)
    ap.add_argument("--ld-lld", default=os.path.join(root, "out/bin/ld.lld"))
    ap.add_argument("--work-dir", default=os.path.join(root, "out/lld-test"))
    args, lit_args = ap.parse_known_args()

    src = os.path.realpath(args.llvm_project)
    llvm_bin = os.path.realpath(args.llvm_bin)
    ld_lld = os.path.realpath(args.ld_lld)
    work = os.path.realpath(args.work_dir)

    # A bin directory with the LLVM tools, except that the linker is picolld.
    bin_dir = os.path.join(work, "bin")
    os.makedirs(bin_dir, exist_ok=True)
    for name in os.listdir(bin_dir):
        os.unlink(os.path.join(bin_dir, name))
    for name in os.listdir(llvm_bin):
        if name not in LLD_NAMES:
            os.symlink(os.path.join(llvm_bin, name), os.path.join(bin_dir, name))
    # lit.cfg.py requires all lld flavors; only ld.lld works.
    for name in LLD_NAMES:
        os.symlink(ld_lld, os.path.join(bin_dir, name))

    obj_root = os.path.join(work, "lld")
    os.makedirs(os.path.join(obj_root, "test"), exist_ok=True)
    site_cfg = os.path.join(obj_root, "test", "lit.site.cfg.py")
    with open(site_cfg, "w") as f:
        f.write(f"""\
import lit.util
config.have_dia_sdk = False
config.llvm_src_root = {os.path.join(src, "llvm")!r}
config.llvm_obj_root = {work!r}
config.llvm_tools_dir = {bin_dir!r}
config.llvm_libs_dir = {os.path.join(work, "lib")!r}
config.llvm_shlib_dir = {os.path.join(work, "lib")!r}
config.llvm_shlib_ext = ".so"
config.lit_tools_dir = ""
config.enable_backtrace = 1
config.errc_messages = "No such file or directory;Is a directory;Invalid argument;Permission denied"
config.lld_obj_root = {obj_root!r}
config.lld_libs_dir = {os.path.join(work, "lib")!r}
config.lld_tools_dir = {bin_dir!r}
config.host_triple = "x86_64-unknown-linux-gnu"
config.target_triple = "x86_64-unknown-linux-gnu"
config.python_executable = {sys.executable!r}
config.have_zlib = 1
config.have_zstd = 1
config.have_libxml2 = 0
config.sizeof_void_p = 8
config.ld_lld_default_mingw = 0
config.build_examples = 0
config.has_plugins = 0
config.linked_bye_extension = 0
config.enable_threads = 1
import lit.llvm
lit.llvm.initialize(lit_config, config)
lit_config.load_config(config, {os.path.join(src, "lld/test/lit.cfg.py")!r})
""")

    sys.path.insert(0, os.path.join(src, "llvm/utils/lit"))
    from lit.main import main as lit_main
    config_map = {
        os.path.normcase(os.path.join(src, "lld/test/lit.cfg.py")): site_cfg
    }
    if not any(os.path.exists(a) for a in lit_args):
        lit_args.append(os.path.join(src, "lld/test/ELF"))
    sys.argv = [sys.argv[0]] + lit_args
    lit_main({"build_mode": ".", "config_map": config_map})

if __name__ == "__main__":
    main()
