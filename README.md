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
