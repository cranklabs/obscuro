# Changelog

## [1.15.0](https://github.com/cranklabs/obscuro/compare/v1.14.0...v1.15.0) (2026-12-15)


### Features

* **migrate:** add obscuro migrate command to upgrade legacy v1 vaults to v2 AAD ([#30](https://github.com/cranklabs/obscuro/issues/30)) ([644eb04](https://github.com/cranklabs/obscuro/commit/644eb04dbb974a177027b9adc9fe625e3b0a243c))

## [1.14.0](https://github.com/cranklabs/obscuro/compare/v1.13.1...v1.14.0) (2026-12-15)


### Features

* **crypto:** bind AES-256-GCM ciphertexts to namespace and key via v2 AAD format ([#28](https://github.com/cranklabs/obscuro/issues/28)) ([f15eefd](https://github.com/cranklabs/obscuro/commit/f15eefd4cf39bebc5c634ac1c51e75b2cf674e9c))


### Bug Fixes

* **auth:** clear managed password files and reject relative pwfile config dirs ([#22](https://github.com/cranklabs/obscuro/issues/22)) ([0bba12c](https://github.com/cranklabs/obscuro/commit/0bba12c2e1d4853a46cadb3ddfd7538a58b81843))
* **inject:** perform single-pass placeholder replacement to prevent double-substitution ([#23](https://github.com/cranklabs/obscuro/issues/23)) ([136568f](https://github.com/cranklabs/obscuro/commit/136568fa3d4377d139585e789033c0dc2b3153ac))
* **upgrade:** point installer and upgrader to cranklabs/obscuro and fail closed on cosign errors ([#24](https://github.com/cranklabs/obscuro/issues/24)) ([e33157a](https://github.com/cranklabs/obscuro/commit/e33157a292b0fd833d8c0542d3960fa156b32809))

## [1.13.1](https://github.com/cranklabs/obscuro/compare/v1.13.0...v1.13.1) (2026-12-10)


### Bug Fixes

* **deps:** update Go toolchain and golang.org/x dependencies ([#10](https://github.com/cranklabs/obscuro/issues/10)) ([e9dc5be](https://github.com/cranklabs/obscuro/commit/e9dc5be19c55959133ace97a3678199da6caf68c)), closes [#9](https://github.com/cranklabs/obscuro/issues/9)
