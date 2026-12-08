# gdbe (Godot Better Encrypt)

A single-file Python utility for building custom Godot 4 export templates across desktop, mobile, and web targets with basic anti-extraction hardening.

By default, Godot stores the 32-byte `.pck` encryption key as a static array inside the binary, allowing automated tools like `KeyDot` or `godot-key-extract` to dump it in seconds. `gdbe` patches the engine source before compilation to reconstruct the key on the stack at runtime using a randomized XOR mask, strips debug symbols, and optionally replaces the `GDPC` magic header.

Zero external Python dependencies — uses only the standard library.

## Supported Platforms & Toolchains

`gdbe` wraps SCons with presets for all official Godot 4 targets. You still need the corresponding platform SDK/compiler installed on your host machine:

| Platform | Architectures | Required Toolchain |
| :--- | :--- | :--- |
| `windows` | `x86_64`, `x86_32`, `arm64` | MSVC (Visual Studio Build Tools) or MinGW-w64 |
| `linuxbsd` | `x86_64`, `x86_32`, `arm64`, `arm32`, `rv64` | GCC or Clang + X11/Wayland/ALSA dev libraries |
| `macos` | `universal`, `arm64`, `x86_64` | macOS with Xcode (or OSXCross on Linux) |
| `android` | `arm64`, `arm32`, `x86_64`, `x86_32` | JDK 17 + `ANDROID_HOME` & `ANDROID_NDK_ROOT` set |
| `ios` | `arm64`, `x86_64` | macOS with Xcode and iOS SDK |
| `web` | `wasm32` | Emscripten SDK (`emsdk`) activated in shell |

Python **3.9+** and **SCons** (`pip install scons`) are required for all targets.

## Usage

Run without arguments to open the interactive menu:

```bash
python gdbe.py
```

Or use CLI subcommands directly:

### 1. Generate an encryption key
```bash
python gdbe.py keygen
```
Outputs a 64-character hex key. Paste this into Godot's export preset (`Export -> Encryption -> Encryption Key`).

### 2. Build export templates
`gdbe` downloads the requested Godot tag (or uses `--src`), patches `core/io/file_access_pack.cpp`, compiles a release template without debug symbols, and restores the source files afterward.

```bash
# Windows (x86_64) with custom magic header and LTO
python gdbe.py build --ver 4.3 --platform windows --key YOUR_KEY --magic GAME --lto

# Linux (x86_64)
python gdbe.py build --ver 4.3 --platform linuxbsd --arch x86_64 --key YOUR_KEY --magic GAME

# macOS Universal binary (compiles arm64 + x86_64 and merges via lipo)
python gdbe.py build --ver 4.3 --platform macos --arch universal --key YOUR_KEY --magic GAME

# Android (arm64)
python gdbe.py build --ver 4.3 --platform android --arch arm64 --key YOUR_KEY --magic GAME

# Web (WASM32)
python gdbe.py build --ver 4.3 --platform web --key YOUR_KEY --magic GAME

# Pass extra SCons flags if needed (e.g., threaded web build)
python gdbe.py build --src ./godot-4.3-stable --platform web --key YOUR_KEY --scons-args threads=yes
```

Compiled templates appear in the `bin/` folder inside the Godot source directory. Assign them under `Custom Template -> Release` in Godot's export window.

### 3. Patch exported builds (if using `--magic`)
If you replaced `GDPC` with a custom 4-character signature, the stock Godot editor will still write `GDPC` when exporting. Instead of recompiling the editor, run `patch` on your exported build:

```bash
# Works on standalone .pck, desktop binaries with embedded PCK, .apk/.aab, and Web .zip exports
python gdbe.py patch ./build/my_game.exe --magic GAME
python gdbe.py patch ./build/my_game.x86_64 --magic GAME
python gdbe.py patch ./build/my_game.apk --magic GAME
python gdbe.py patch ./build/web_export.zip --magic GAME
```

*(Note: For Android `.apk` / `.aab`, modifying files inside the archive invalidates the signature, so re-sign it with `apksigner` afterward).*

## Caveats

* This stops automated unpackers and casual asset extraction. Anyone with a debugger (`x64dbg`, `Ghidra`, browser DevTools) willing to dump process memory at runtime can still extract decrypted assets, as with any client-side protection.
* Tested on Godot 4.x. If a future engine update changes `FileAccessEncrypted::open_and_parse` in `core/io/file_access_pack.cpp`, the regex in `patch_godot_sources` will need to be updated.
