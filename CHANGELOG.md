# Changelog

## [1.16.0](https://github.com/cranklabs/obscuro/compare/v1.15.0...v1.16.0) (2026-12-15)


### Features

* **cli:** add --json output to list and auth status and make empty list script-safe ([#51](https://github.com/cranklabs/obscuro/issues/51)) ([b8d084b](https://github.com/cranklabs/obscuro/commit/b8d084be951c65b495bea7c71b6f91f36fb69a69))
* **crypto:** add strict v2-only AAD enforcement and migrate --json/--exit-code/--enforce-v2 ([#50](https://github.com/cranklabs/obscuro/issues/50)) ([e87aadb](https://github.com/cranklabs/obscuro/commit/e87aadb44f2a4f212abb52407f427308fcb371e3))
* **inject:** add passwordless --check validation and skip auth when no placeholders exist ([#45](https://github.com/cranklabs/obscuro/issues/45)) ([8da471d](https://github.com/cranklabs/obscuro/commit/8da471d657f3a9a30f0928e7be41c4380cdd4f47))
* **keys:** add AAD-safe obscuro mv and namespace delete commands ([#48](https://github.com/cranklabs/obscuro/issues/48)) ([1b7a035](https://github.com/cranklabs/obscuro/commit/1b7a035df8a0cf30fb3bcd3ae7d308a23b16fd38))
* **rekey:** add obscuro rekey command to rotate master password and salt ([#49](https://github.com/cranklabs/obscuro/issues/49)) ([aec70b1](https://github.com/cranklabs/obscuro/commit/aec70b16b541971d64a53c03773381e211067e8e))
* **set:** add in-process secret generation via --generate ([#46](https://github.com/cranklabs/obscuro/issues/46)) ([38d372e](https://github.com/cranklabs/obscuro/commit/38d372e5c91ad370a75d726974bba6d436ba6ec0))


### Bug Fixes

* **cli:** skip update check on completion/piped commands and add dynamic shell completions ([#52](https://github.com/cranklabs/obscuro/issues/52)) ([b6fc1c5](https://github.com/cranklabs/obscuro/commit/b6fc1c57965eb689582534e317d0a5d24aa440d0))
* **init:** honor --password-file and OBSCURO_PASSWORD for headless init ([#43](https://github.com/cranklabs/obscuro/issues/43)) ([cc90b1a](https://github.com/cranklabs/obscuro/commit/cc90b1a3872962deec49e2b09e24c426d5505aed))
* **run:** strip OBSCURO_PASSWORD from child env, add --no-override, and silence child exit error ([#47](https://github.com/cranklabs/obscuro/issues/47)) ([0bb6530](https://github.com/cranklabs/obscuro/commit/0bb65302aaa695193fd1c443f801fb0be8f81328))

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
