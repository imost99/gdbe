import os
import re
import sys
import struct
import shutil
import secrets
import zipfile
import argparse
import urllib.request
import subprocess
from pathlib import Path

PLATFORM_PRESETS = {
    "windows": {
        "archs": ["x86_64", "x86_32", "arm64"],
        "default_arch": "x86_64",
        "extra_flags": ["d3d12=no", "accesskit=no"],
        "notes": "Requires MSVC (x64 Native Tools Prompt) or MinGW-w64.",
    },
    "linuxbsd": {
        "archs": ["x86_64", "x86_32", "arm64", "arm32", "rv64"],
        "default_arch": "x86_64",
        "extra_flags": [],
        "notes": "Requires GCC/Clang and X11/Wayland/ALSA dev headers (or Linux cross-toolchain).",
    },
    "macos": {
        "archs": ["x86_64", "arm64", "universal"],
        "default_arch": "universal",
        "extra_flags": [],
        "notes": "Requires Xcode on macOS or OSXCross on Linux. 'universal' builds both x86_64 and arm64.",
    },
    "android": {
        "archs": ["arm64", "arm32", "x86_64", "x86_32"],
        "default_arch": "arm64",
        "extra_flags": ["generate_apk=yes"],
        "notes": "Requires ANDROID_HOME / ANDROID_NDK_ROOT environment variables and JDK 17.",
    },
    "ios": {
        "archs": ["arm64", "x86_64"],
        "default_arch": "arm64",
        "extra_flags": [],
        "notes": "Requires macOS with Xcode and iOS SDK installed.",
    },
    "web": {
        "archs": ["wasm32"],
        "default_arch": "wasm32",
        "extra_flags": ["threads=no"],
        "notes": "Requires Emscripten SDK (emsdk) activated in the current shell.",
    },
}


def clear_screen():
    os.system("cls" if os.name == "nt" else "clear")


def print_banner():
    print("=" * 64)
    print("  gdbe — Godot Better Encrypt")
    print("=" * 64)


def check_environment() -> dict:
    return {
        "git": shutil.which("git"),
        "scons": shutil.which("scons"),
        "desktop_cc": (
            shutil.which("cl")
            or shutil.which("g++")
            or shutil.which("clang++")
            or shutil.which("x86_64-w64-mingw32-g++")
        ),
        "emcc": shutil.which("emcc"),
        "android_ndk": os.environ.get("ANDROID_NDK_ROOT") or os.environ.get("ANDROID_HOME"),
        "xcode": shutil.which("xcodebuild"),
    }


def print_env_status() -> bool:
    tools = check_environment()
    print("\n[Environment Check]")
    print(f"  Git:          {'OK (' + tools['git'] + ')' if tools['git'] else 'NOT FOUND (needed to auto-download sources)'}")
    print(f"  SCons:        {'OK (' + tools['scons'] + ')' if tools['scons'] else 'NOT FOUND (run: pip install scons)'}")
    print(f"  Desktop C++:  {'OK (' + tools['desktop_cc'] + ')' if tools['desktop_cc'] else 'NOT FOUND (MSVC / GCC / Clang / MinGW)'}")
    print(f"  Web (emcc):   {'OK (' + tools['emcc'] + ')' if tools['emcc'] else 'NOT SET (activate emsdk for Web builds)'}")
    print(f"  Android NDK:  {'OK (' + tools['android_ndk'] + ')' if tools['android_ndk'] else 'NOT SET (set ANDROID_NDK_ROOT for Android)'}")
    print(f"  Apple Xcode:  {'OK (' + tools['xcode'] + ')' if tools['xcode'] else 'NOT FOUND (macOS/iOS builds require Xcode)'}")
    return bool(tools["scons"])


def validate_hex_key(hex_key: str) -> bytes:
    hex_key = hex_key.strip()
    if len(hex_key) != 64:
        raise ValueError(f"Encryption key must be 64 hex characters long (got {len(hex_key)}).")
    try:
        return bytes.fromhex(hex_key)
    except ValueError as e:
        raise ValueError("Key contains invalid characters (only 0-9 and a-f are allowed).") from e


def magic_str_to_hex(magic_str: str) -> str:
    if len(magic_str) != 4:
        raise ValueError("Header magic signature must be exactly 4 ASCII characters.")
    raw = magic_str.encode("ascii")
    val = struct.unpack("<I", raw)[0]
    return f"0x{val:08X}"


def download_godot_source(version_tag: str, dest_dir: Path) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    if "-" not in version_tag:
        version_tag = f"{version_tag}-stable"

    target_path = dest_dir / f"godot-{version_tag}"
    if target_path.exists() and (target_path / "SConstruct").exists():
        print(f"[+] Godot {version_tag} sources already exist at {target_path}")
        return target_path

    git_bin = shutil.which("git")
    if git_bin:
        print(f"[*] Cloning godotengine/godot ({version_tag})...")
        cmd = [
            git_bin,
            "clone",
            "--depth",
            "1",
            "--branch",
            version_tag,
            "https://github.com/godotengine/godot.git",
            str(target_path),
        ]
        subprocess.run(cmd, check=True)
        return target_path

    zip_url = f"https://github.com/godotengine/godot/archive/refs/tags/{version_tag}.zip"
    zip_file = dest_dir / f"{version_tag}.zip"
    print(f"[*] Git not found. Downloading ZIP archive: {zip_url}...")
    urllib.request.urlretrieve(zip_url, zip_file)

    print("[*] Extracting archive...")
    with zipfile.ZipFile(zip_file, "r") as zf:
        zf.extractall(dest_dir)
    zip_file.unlink(missing_ok=True)
    return target_path


def generate_xor_arrays(key_bytes: bytes) -> tuple[str, str]:
    mask_bytes = secrets.token_bytes(32)
    masked_bytes = bytes(k ^ m for k, m in zip(key_bytes, mask_bytes))
    fmt = lambda b: ", ".join(f"0x{x:02X}" for x in b)
    return fmt(masked_bytes), fmt(mask_bytes)


def patch_godot_sources(godot_dir: Path, key_bytes: bytes, custom_magic: str = None):
    pack_cpp = godot_dir / "core" / "io" / "file_access_pack.cpp"
    pack_h = godot_dir / "core" / "io" / "file_access_pack.h"

    if not pack_cpp.exists() or not pack_h.exists():
        raise FileNotFoundError(f"Core source files not found in {godot_dir}.")

    shutil.copy2(pack_cpp, pack_cpp.with_suffix(".cpp.gdbe_bak"))
    shutil.copy2(pack_h, pack_h.with_suffix(".h.gdbe_bak"))

    masked_str, mask_str = generate_xor_arrays(key_bytes)
    cpp_content = pack_cpp.read_text(encoding="utf-8")

    pattern = re.compile(
        r"(\w+)->open_and_parse\(\s*"
        r"([^,]+?)\s*,\s*"
        r"([^,]+?)\s*,\s*"
        r"((?:FileAccessEncrypted::)?MODE_READ(?:\s*,\s*[^)]+?)?)"
        r"\s*\)",
        re.DOTALL,
    )

    def replacement(match):
        fae_var = match.group(1).strip()
        file_var = match.group(2).strip()
        mode_and_rest = match.group(4).strip()
        return f"""([&]() -> Error {{
        const uint8_t m_key[32] = {{ {masked_str} }};
        const uint8_t m_mask[32] = {{ {mask_str} }};
        uint8_t r_key[32];
        for (int i = 0; i < 32; i++) {{
            volatile uint8_t k = m_key[i];
            volatile uint8_t m = m_mask[i];
            r_key[i] = k ^ m;
        }}
        Vector<uint8_t> key_vec;
        key_vec.resize(32);
        memcpy(key_vec.ptrw(), r_key, 32);
        Error e = {fae_var}->open_and_parse({file_var}, key_vec, {mode_and_rest});
        for (int i = 0; i < 32; i++) {{ ((volatile uint8_t *)r_key)[i] = 0; }}
        return e;
    }})()"""

    new_cpp, count = pattern.subn(replacement, cpp_content)
    if count == 0:
        debug_match = re.search(r".{0,120}open_and_parse.{0,200}", cpp_content, re.DOTALL)
        snippet = debug_match.group(0) if debug_match else "open_and_parse not found at all"
        raise RuntimeError(
            f"Could not match open_and_parse signature in file_access_pack.cpp.\nFound snippet:\n{snippet}"
        )

    pack_cpp.write_text(new_cpp, encoding="utf-8")
    print(f"[+] Injected runtime key obfuscation (injection points: {count}).")

    if custom_magic:
        magic_hex = magic_str_to_hex(custom_magic)
        h_content = pack_h.read_text(encoding="utf-8")
        new_h, h_count = re.subn(
            r"#define\s+PACK_HEADER_MAGIC\s+0x[0-9A-Fa-f]+",
            f"#define PACK_HEADER_MAGIC {magic_hex}",
            h_content,
        )
        if h_count == 0:
            raise RuntimeError("Could not find PACK_HEADER_MAGIC definition in file_access_pack.h.")
        pack_h.write_text(new_h, encoding="utf-8")
        print(f"[+] Changed PCK header magic to '{custom_magic}' ({magic_hex}).")

def restore_godot_sources(godot_dir: Path):
    for ext in [".cpp", ".h"]:
        orig = godot_dir / "core" / "io" / f"file_access_pack{ext}"
        bak = orig.with_suffix(f"{ext}.gdbe_bak")
        if bak.exists():
            shutil.move(bak, orig)


def build_macos_universal(godot_dir: Path, use_lto: bool, jobs: int):
    """Compiles arm64 + x86_64 slices and merges them with lipo."""
    scons_bin = shutil.which("scons")
    for arch in ("arm64", "x86_64"):
        cmd = [
            scons_bin,
            "platform=macos",
            "target=template_release",
            f"arch={arch}",
            "optimize=speed",
            f"lto={'full' if use_lto else 'none'}",
            "debug_symbols=no",
            f"-j{jobs}",
        ]
        print(f"\n[*] Building macOS slice ({arch}): {' '.join(cmd)}\n")
        subprocess.run(cmd, cwd=godot_dir, check=True)

    lipo_bin = shutil.which("lipo")
    bin_dir = godot_dir / "bin"
    arm_bin = bin_dir / "godot.macos.template_release.arm64"
    x86_bin = bin_dir / "godot.macos.template_release.x86_64"
    uni_bin = bin_dir / "godot.macos.template_release.universal"

    if lipo_bin and arm_bin.exists() and x86_bin.exists():
        print("[*] Creating universal macOS binary via lipo...")
        subprocess.run([lipo_bin, "-create", str(arm_bin), str(x86_bin), "-output", str(uni_bin)], check=True)
    else:
        print("[!] 'lipo' not found — separate arm64 and x86_64 binaries were kept in bin/.")


def run_scons_build(
    godot_dir: Path,
    platform: str,
    arch: str,
    use_lto: bool,
    jobs: int,
    extra_scons_args: list[str] = None,
):
    scons_bin = shutil.which("scons")
    if not scons_bin:
        raise RuntimeError("SCons not found in PATH.")

    if platform not in PLATFORM_PRESETS:
        raise ValueError(f"Unsupported platform '{platform}'. Valid options: {', '.join(PLATFORM_PRESETS.keys())}")

    preset = PLATFORM_PRESETS[platform]
    arch = arch or preset["default_arch"]

    if platform == "macos" and arch == "universal":
        build_macos_universal(godot_dir, use_lto, jobs)
        return

    # LTO on Web (Emscripten) or Android can sometimes break linking depending on NDK/emsdk version
    lto_flag = "full" if use_lto else "none"

    cmd = [
        scons_bin,
        f"platform={platform}",
        "target=template_release",
        f"arch={arch}",
        "optimize=speed",
        f"lto={lto_flag}",
        "debug_symbols=no",
        f"-j{jobs}",
    ]
    cmd.extend(preset["extra_flags"])
    if extra_scons_args:
        cmd.extend(extra_scons_args)

    print(f"\n[*] Platform note: {preset['notes']}")
    print(f"[*] Running SCons: {' '.join(cmd)}\n")
    subprocess.run(cmd, cwd=godot_dir, check=True)


def execute_build_pipeline(
    godot_dir: Path,
    hex_key: str,
    custom_magic: str = None,
    platform: str = None,
    arch: str = None,
    use_lto: bool = False,
    jobs: int = None,
    extra_scons_args: list[str] = None,
):
    if not shutil.which("scons"):
        raise RuntimeError("SCons is not installed or not in PATH.")

    key_bytes = validate_hex_key(hex_key)
    if custom_magic:
        magic_str_to_hex(custom_magic)

    if not platform:
        if os.name == "nt":
            platform = "windows"
        elif sys.platform == "darwin":
            platform = "macos"
        else:
            platform = "linuxbsd"

    jobs = jobs or os.cpu_count() or 4

    patch_godot_sources(godot_dir, key_bytes, custom_magic)
    try:
        run_scons_build(godot_dir, platform, arch, use_lto, jobs, extra_scons_args)
        print(f"\n[DONE] Template compiled successfully! Output directory: {godot_dir / 'bin'}")
        if custom_magic:
            print(f"[!] Remember to run 'gdbe.py patch <exported_file> --magic {custom_magic}' after exporting.")
    finally:
        print("[*] Restoring original Godot source files...")
        restore_godot_sources(godot_dir)


def _patch_raw_pck_bytes(data: bytearray, new_magic_bytes: bytes) -> bool:
    old_magic_bytes = b"GDPC"
    # Standalone .pck
    if data[:4] == old_magic_bytes:
        data[:4] = new_magic_bytes
        return True

    # Embedded PCK at the end of a binary (.exe / Linux ELF / macOS Mach-O)
    if len(data) >= 12 and data[-4:] == old_magic_bytes:
        pck_size = struct.unpack("<Q", data[-12:-4])[0]
        pck_start = len(data) - 12 - pck_size
        if pck_start >= 0 and data[pck_start : pck_start + 4] == old_magic_bytes:
            data[pck_start : pck_start + 4] = new_magic_bytes
            data[-4:] = new_magic_bytes
            return True

    return False


def patch_exported_artifact(file_path: Path, new_magic: str):
    """
    Replaces GDPC header magic in:
    - Standalone .pck files (Desktop, macOS .app/Contents/Resources/*.pck, iOS)
    - Executables with embedded PCK (.exe, Linux ELF, macOS Mach-O)
    - Android .apk / .aab and Web .zip exports containing packed resources
    """
    if len(new_magic) != 4:
        raise ValueError("New magic signature must be exactly 4 ASCII characters.")

    new_magic_bytes = new_magic.encode("ascii")
    if not file_path.exists():
        raise FileNotFoundError(f"File not found: {file_path}")

    # Case 1: ZIP-based containers (.apk, .aab, Web .zip)
    if zipfile.is_zipfile(file_path):
        tmp_zip = file_path.with_suffix(file_path.suffix + ".gdbe_tmp")
        patched_entries = []

        with zipfile.ZipFile(file_path, "r") as zin, zipfile.ZipFile(tmp_zip, "w") as zout:
            for item in zin.infolist():
                raw = bytearray(zin.read(item.filename))
                if item.filename.endswith((".pck", ".pack")) and _patch_raw_pck_bytes(raw, new_magic_bytes):
                    patched_entries.append(item.filename)
                    # Store Android assets uncompressed (ZIP_STORED) if originally uncompressed
                    zout.writestr(item, bytes(raw), compress_type=item.compress_type)
                else:
                    zout.writestr(item, bytes(raw), compress_type=item.compress_type)

        if not patched_entries:
            tmp_zip.unlink(missing_ok=True)
            raise RuntimeError("No unpatched .pck/.pack files with 'GDPC' header found inside archive.")

        shutil.move(tmp_zip, file_path)
        print(f"[+] Patched archive entries ({', '.join(patched_entries)}) to '{new_magic}'.")
        if file_path.suffix.lower() in (".apk", ".aab"):
            print("[!] Android note: re-sign the APK/AAB with apksigner/jarsigner after modifying its contents.")
        return

    # Case 2: Raw .pck or native executable with embedded PCK
    data = bytearray(file_path.read_bytes())
    if _patch_raw_pck_bytes(data, new_magic_bytes):
        file_path.write_bytes(data)
        print(f"[+] Patched '{file_path.name}' header magic to '{new_magic}'.")
        return

    raise RuntimeError("'GDPC' signature not found. The file may already be patched or invalid.")


# --- Interactive Menu ---

def menu_build_template():
    print("\n--- Build Protected Export Template ---")
    print("  1. Use local Godot source directory")
    print("  2. Download Godot version from GitHub")
    src_choice = input("Select [1/2]: ").strip()

    try:
        if src_choice == "2":
            ver = input("Godot version (e.g., 4.3 or 4.4-beta1): ").strip()
            godot_dir = download_godot_source(ver, Path.cwd() / "gdbe_sources")
        else:
            raw_path = input("Path to Godot source folder: ").strip().strip('"')
            godot_dir = Path(raw_path).resolve()

        hex_key = input("64-character hex encryption key: ").strip()
        magic_input = input("Custom 4-char PCK magic header (Enter to keep GDPC): ").strip()
        custom_magic = magic_input if magic_input else None

        print("\nAvailable platforms:")
        for idx, (p_name, p_info) in enumerate(PLATFORM_PRESETS.items(), 1):
            print(f"  {idx}. {p_name:<10} (archs: {', '.join(p_info['archs'])})")

        plat_input = input("Target platform name or number [windows]: ").strip().lower()
        plat_keys = list(PLATFORM_PRESETS.keys())
        if plat_input.isdigit() and 1 <= int(plat_input) <= len(plat_keys):
            plat = plat_keys[int(plat_input) - 1]
        else:
            plat = plat_input or ("windows" if os.name == "nt" else "linuxbsd")

        if plat not in PLATFORM_PRESETS:
            raise ValueError(f"Unknown platform: {plat}")

        preset = PLATFORM_PRESETS[plat]
        arch = input(f"Architecture [{preset['default_arch']}]: ").strip() or preset["default_arch"]
        extra_raw = input("Extra SCons flags (optional, space-separated): ").strip()
        extra_args = extra_raw.split() if extra_raw else []

        use_lto = input("Enable LTO? (slower build, harder to reverse) [y/N]: ").strip().lower() == "y"
        jobs = int(input(f"CPU threads [{os.cpu_count()}]: ").strip() or os.cpu_count())

        execute_build_pipeline(godot_dir, hex_key, custom_magic, plat, arch, use_lto, jobs, extra_args)
    except Exception as e:
        print(f"\n[ERROR] {e}")

    input("\nPress Enter to continue...")


def menu_patch_binary():
    print("\n--- Patch Exported .pck / .exe / .apk / .zip Header ---")
    try:
        raw_file = input("Path to exported artifact (.pck, .exe, binary, .apk, .zip): ").strip().strip('"')
        new_magic = input("4-character custom magic header: ").strip()
        patch_exported_artifact(Path(raw_file).resolve(), new_magic)
    except Exception as e:
        print(f"\n[ERROR] {e}")

    input("\nPress Enter to continue...")


def menu_generate_key():
    print("\n--- Generated AES-256 Key ---")
    print(f"\n{secrets.token_hex(32)}\n")
    input("Press Enter to continue...")


def main_menu():
    while True:
        clear_screen()
        print_banner()
        print("  1. Build protected export template (Windows/Linux/macOS/Android/iOS/Web)")
        print("  2. Patch header in exported artifact (.pck / .exe / .apk / .zip)")
        print("  3. Generate encryption key (64 hex)")
        print("  4. Check build environment & toolchains")
        print("  0. Exit")
        print("-" * 64)

        choice = input("Choice: ").strip()
        if choice == "1":
            menu_build_template()
        elif choice == "2":
            menu_patch_binary()
        elif choice == "3":
            menu_generate_key()
        elif choice == "4":
            print_env_status()
            input("\nPress Enter to continue...")
        elif choice == "0":
            sys.exit(0)


# --- CLI Parser ---

def parse_cli():
    parser = argparse.ArgumentParser(
        prog="gdbe",
        description="Godot Better Encrypt — build multi-platform Godot 4 export templates with runtime key obfuscation.",
    )
    subparsers = parser.add_subparsers(dest="command")

    # build
    p_build = subparsers.add_parser("build", help="Build a protected export template")
    src_group = p_build.add_mutually_exclusive_group(required=True)
    src_group.add_argument("--src", type=Path, help="Path to local Godot sources")
    src_group.add_argument("--ver", type=str, help="Godot version tag to download from GitHub (e.g., 4.3)")

    p_build.add_argument("--key", required=True, help="64-character hex encryption key")
    p_build.add_argument("--magic", default=None, help="Custom 4-char header magic instead of GDPC")
    p_build.add_argument(
        "--platform",
        choices=list(PLATFORM_PRESETS.keys()),
        default=None,
        help="Target platform (windows, linuxbsd, macos, android, ios, web)",
    )
    p_build.add_argument("--arch", default=None, help="Target architecture (e.g., x86_64, arm64, universal, wasm32)")
    p_build.add_argument("--lto", action="store_true", help="Enable full LTO during linking")
    p_build.add_argument("-j", "--jobs", type=int, default=os.cpu_count(), help="Number of CPU threads")
    p_build.add_argument("--scons-args", nargs="*", default=[], help="Additional SCons flags (e.g., threads=yes)")

    # patch
    p_patch = subparsers.add_parser("patch", help="Replace GDPC header in exported .pck, binary, .apk, or Web .zip")
    p_patch.add_argument("file", type=Path, help="Path to exported file")
    p_patch.add_argument("--magic", required=True, help="4-character custom magic header")

    # keygen
    subparsers.add_parser("keygen", help="Generate a 64-character hex key")

    # check
    subparsers.add_parser("check", help="Check installed compilers and SDKs")

    args = parser.parse_args()

    if not args.command:
        main_menu()
        return

    try:
        if args.command == "keygen":
            print(secrets.token_hex(32))
        elif args.command == "check":
            sys.exit(0 if print_env_status() else 1)
        elif args.command == "patch":
            patch_exported_artifact(args.file.resolve(), args.magic)
        elif args.command == "build":
            godot_dir = (
                download_godot_source(args.ver, Path.cwd() / "gdbe_sources")
                if args.ver
                else args.src.resolve()
            )
            execute_build_pipeline(
                godot_dir=godot_dir,
                hex_key=args.key,
                custom_magic=args.magic,
                platform=args.platform,
                arch=args.arch,
                use_lto=args.lto,
                jobs=args.jobs,
                extra_scons_args=args.scons_args,
            )
    except Exception as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    parse_cli()