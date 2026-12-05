# Changelog

## [0.1.0-beta.3](https://github.com/SteveOberst/Cryptseal/compare/v0.1.0-beta.2...v0.1.0-beta.3) (2026-12-05)


### Features

* **jvm:** add a compact SDK for system providers ([1a3ea61](https://github.com/SteveOberst/Cryptseal/commit/1a3ea61e9836ec934f8b9775f4446d02d7cfd7d5))


### Bug Fixes

* **jvm:** reclaim Windows native files after process exit ([593cac2](https://github.com/SteveOberst/Cryptseal/commit/593cac2a8b6bfacb37f59dbacfd269f811f31182))

## [0.1.0-beta.2](https://github.com/SteveOberst/Cryptseal/compare/v0.1.0-beta.1...v0.1.0-beta.2) (2026-12-05)


### ⚠ BREAKING CHANGES

* **storage:** native library and bindings must target ABI 5.

### Features

* **api:** configure and cancel individual native operations ([5c93c1d](https://github.com/SteveOberst/Cryptseal/commit/5c93c1d974f910eb31dd8bab33378050fd8f6b08))
* **jvm:** expose nonthrowing native load status ([6a7cccf](https://github.com/SteveOberst/Cryptseal/commit/6a7cccf1160b2130727ceed5afb64ed20caf0847))
* **linux:** add TPM silent storage adapter ([ee2cdf0](https://github.com/SteveOberst/Cryptseal/commit/ee2cdf0be373b7814d5a83177fd65552af681437))
* **macos:** add silent Secure Enclave storage in preview ([e39ae52](https://github.com/SteveOberst/Cryptseal/commit/e39ae52c87509d1f7ade2f3980813ced30a7ba5b))
* **macos:** pass prompt reasons to LocalAuthentication ([4be9a5c](https://github.com/SteveOberst/Cryptseal/commit/4be9a5cd793b5b2f6c07ec9c959c6f2e182d6c32))
* **storage:** add a silent TPM storage policy for Windows ([794bac1](https://github.com/SteveOberst/Cryptseal/commit/794bac10d94d954ad08e23cb9d833628d4dfa579))


### Bug Fixes

* **api:** cover in-flight cancellation and wipe JNI signing input ([c9ee383](https://github.com/SteveOberst/Cryptseal/commit/c9ee383a0b4fb9e369b610bec2766e5f1720aa30))
* **api:** distinguish operation cancellation from prompt dismissal ([fbc0766](https://github.com/SteveOberst/Cryptseal/commit/fbc07669574d8184564dae7b4bcd4efe528602b5))
* **build:** support Linux Clang AST spelling and macOS threads ([3a8f10e](https://github.com/SteveOberst/Cryptseal/commit/3a8f10e163c99e1e4bd0973649660978e4d69268))
* **jvm:** preserve load diagnostics and validate the native Fabric path ([599a62c](https://github.com/SteveOberst/Cryptseal/commit/599a62ccbc1bcaeda528f716f03e49aac7ee4e33))
* **linux:** finalize optional TPM APIs through loader ([42d3826](https://github.com/SteveOberst/Cryptseal/commit/42d38260108cc8dced4d42f76945601c6da6bf11))
* **linux:** honor TPM storage key output contract ([bd1ac49](https://github.com/SteveOberst/Cryptseal/commit/bd1ac4999a2235368db17b0a1bbc5432f0a6b63d))
* **windows:** restore Platform Crypto Provider credential deletion ([e8147e0](https://github.com/SteveOberst/Cryptseal/commit/e8147e01d0759da38b1111f2af33fd8659bca60b))

## 0.1.0-beta.1 (2026-12-04)


### Features

* add native protected storage and generated SDKs ([f2c0b5e](https://github.com/SteveOberst/Cryptseal/commit/f2c0b5ef5406be149d4768dd0279f889e2dfcded))
* **api:** unify key provider selection across owning APIs ([608ffad](https://github.com/SteveOberst/Cryptseal/commit/608ffadb366e9e30a3eaba6d02b48e42e1089c75))


### Bug Fixes

* **build:** fall back between pinned Maven Central downloads ([5f747d4](https://github.com/SteveOberst/Cryptseal/commit/5f747d4e9a93edbb2324b4b838c5399e3828ecd9))
* **build:** scope native warning flags to C and C++ ([240839a](https://github.com/SteveOberst/Cryptseal/commit/240839a3ce09ff11b1c97a81f6a2fcaf337e26e4))
* **ci:** align Clang parsing with the Windows build toolchain ([e9f9f99](https://github.com/SteveOberst/Cryptseal/commit/e9f9f991545a9c9958796fd48c166db119b7e1a0))
* **ci:** correct macOS architecture audit invocation ([2352939](https://github.com/SteveOberst/Cryptseal/commit/2352939732c3bf0367ce62fb147295d19d54823d))
* **ci:** use the runner image that provides Visual Studio 2022 ([ea9ecb4](https://github.com/SteveOberst/Cryptseal/commit/ea9ecb4edec4a146c51143bbbefab1b920ae6648))
* **macos:** isolate JNAerator on an x64 build JVM ([28b08ab](https://github.com/SteveOberst/Cryptseal/commit/28b08ab4d810baac8ddb600b7c6ab0d128a36fe1))
* **macos:** link native compositions with the C++ driver ([6af7e8a](https://github.com/SteveOberst/Cryptseal/commit/6af7e8a1b4057179622a91c53f151bcfa88d313e))
