"""Check the staged Android source boundary and the native libraries before publishing.

Run from a Git checkout with Python 3.9+. Pass an APK path to check its contents too.
"""

import argparse
import re
import subprocess
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
ABIS = ("arm64-v8a", "armeabi-v7a", "x86_64")
MODULES = {"securelegion-crypto": "securelegion-crypto", "secure-legion-core": "rust-core"}


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True, encoding="utf-8").strip()


def check_source():
    for module, repo in MODULES.items():
        entry = git("ls-files", "--stage", "--", module)
        if not entry.startswith("160000 ") or "\n" in entry:
            raise SystemExit(f"{module} must be a pinned submodule")
        url = git("config", "--blob", ":.gitmodules", "--get", f"submodule.{module}.url")
        if url != f"https://github.com/Secure-Legion/{repo}.git":
            raise SystemExit(f"Unexpected native source repository for {module}")
    for name in git("ls-files", "-z").split("\0"):
        parts = name.lower().split("/")
        if len(parts) > 1 and (
            {"securelegion-crypto", "secure-legion-core", "rust-core", "shared-rust"}
            .intersection(parts[:-1])
            or name.endswith(("/src/network/socks5_client.rs", "/src/network/arti.rs"))
        ):
            raise SystemExit(f"Native source in the Android index: {name}")


def check_libraries(read):
    for abi in ABIS:
        for library in ("libsecurelegion.so", "libsecure_group_mobile.so"):
            name = f"{abi}/{library}"
            data = read(name)
            if not data.startswith(b"\x7fELF"):
                raise SystemExit(f"Missing ELF library: {name}")
            if re.search(rb"user-agent:\s*securelegion", data, re.I):
                raise SystemExit(f"Branded HTTP header in {name}")
            if library == "libsecurelegion.so":
                for marker in [b"HTTPS required", b"HTTP request rejected", b"RustBridge_httpPostViaTor"]:
                    if marker not in data:
                        raise SystemExit(f"Expected HTTPS bridge missing in {name}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", nargs="?", type=Path)
    args = parser.parse_args()
    check_source()
    check_libraries(lambda name: subprocess.check_output(
        ["git", "show", f":app/src/main/jniLibs/{name}"], cwd=ROOT
    ))
    print("Android index and native library checks passed")
    if args.apk:
        with ZipFile(args.apk) as apk:
            check_libraries(lambda name: apk.read("lib/" + name))
        print("Packaged APK native library checks passed")
