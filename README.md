# Wasla (وصلة)

Qt-based cross-platform GUI proxy configuration manager (backend: sing-box).
Supports Windows / Linux.

> Wasla is the independently maintained continuation of NekoRay `4.0.1`
> (MatsuriDayo/nekoray, archived and unmaintained since December 2024),
> rebranded from NekoRay in 2026. The application code is still
> originally based on NekoRay 4.0.1 (2024-12-12); the core dependencies
> are still the upstream-pinned ones and will be replaced in a later
> migration. Wasla exists to keep the client buildable and usable for
> [Faseela](https://github.com/mrdevmohamed/faseela).
> See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for the current state
> and build instructions.

## Download

Prebuilt binaries are published under this repository's
[Releases](https://github.com/mrdevmohamed/wasla/releases) as portable
archives — no installer. Download, extract, and run.

Releases are built by the `build-wasla-cmake` workflow. Assets:

- `wasla-2.0.10-2026-12-06-linux-x64.AppImage`
- `wasla-2.0.10-2026-12-06-debian-x64.deb`
- `wasla-2.0.10-2026-12-06-linux64.zip`
- `wasla-2.0.10-2026-12-06-windows64.zip`

Do **not** use the upstream MatsuriDayo releases:
upstream is unmaintained since December 2024.

## Proxy protocols

- SOCKS (4/4a/5)
- HTTP(S)
- Shadowsocks
- VMess
- VLESS
- Trojan
- TUIC (sing-box)
- NaïveProxy (custom core)
- Hysteria2 (custom core or sing-box)
- Custom Outbound
- Custom Config
- Custom Core

## Subscription

- Raw: some widely used formats (like Shadowsocks, Clash and v2rayN)

## Run

- [Run flags](docs/RunFlags.md)
- [Linux run guide](docs/Run_Linux.md)
- Windows: if a DLL is missing on launch, install the
  [Microsoft C++ Redistributable](https://aka.ms/vs/17/release/vc_redist.x64.exe).

## Build

See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for the supported build
(and its limits). Quick Qt 6 smoke build on Ubuntu 24.04:

```sh
sudo apt-get install cmake ninja-build g++ qt6-base-dev qt6-svg-dev qt6-tools-dev qt6-tools-dev-tools
cmake -S . -B build -G Ninja -DQT_VERSION_MAJOR=6 -DWASLA_NO_EXTERNAL=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

`WASLA_NO_EXTERNAL=ON` disables optional integrations (gRPC/protobuf,
yaml-cpp, ZXing, QHotkey) — it is a smoke build, not the full release
configuration. Full build docs: [docs/Build_Linux.md](docs/Build_Linux.md),
[docs/Build_Windows.md](docs/Build_Windows.md),
[docs/Build_Core.md](docs/Build_Core.md).

## Faseela

Faseela ships this client as an optional networking package (currently
under its old recipe name `nekoray` in
[mrdevmohamed/faseela-repo](https://github.com/mrdevmohamed/faseela-repo)).
That recipe currently repacks the upstream AppImage as a transitional
measure until Wasla publishes its own complete Linux bundle; moving the
recipe to build from this repository is a follow-up step.

## Donations

This fork accepts donations — they help keep the project maintained.
Donation addresses will be listed here.

## Credits

Core:

- [v2fly/v2ray-core](https://github.com/v2fly/v2ray-core) (< 3.10)
- [MatsuriDayo/Matsuri](https://github.com/MatsuriDayo/Matsuri) (< 3.10)
- [MatsuriDayo/v2ray-core](https://github.com/MatsuriDayo/v2ray-core) (< 3.10)
- [XTLS/Xray-core](https://github.com/XTLS/Xray-core) (3.10 <= version <= 3.26)
- [MatsuriDayo/Xray-core](https://github.com/MatsuriDayo/Xray-core) (3.10 <= version <= 3.26)
- [SagerNet/sing-box](https://github.com/SagerNet/sing-box)
- [MatsuriDayo/sing-box-extra](https://github.com/MatsuriDayo/sing-box-extra)

GUI:

- [Qv2ray](https://github.com/Qv2ray/Qv2ray)
- [Qt](https://www.qt.io/)
- [protobuf](https://github.com/protocolbuffers/protobuf)
- [yaml-cpp](https://github.com/jbeder/yaml-cpp)
- [zxing-cpp](https://github.com/nu-book/zxing-cpp)
- [QHotkey](https://github.com/Skycoder42/QHotkey)
- [AppImageKit](https://github.com/AppImage/AppImageKit)

## License

[GNU General Public License v3.0](LICENSE)
