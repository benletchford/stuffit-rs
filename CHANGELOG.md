# Changelog

## [0.4.2](https://github.com/benletchford/stuffit-rs/compare/v0.4.1...v0.4.2) (2026-12-18)


### Performance Improvements

* accelerate Method 13 decoding and Arsenic symbol selection ([41134c8](https://github.com/benletchford/stuffit-rs/commit/41134c89d4ea0a9b33608f9eda2c0f414f5432d8))
* **archive:** decompress archive forks in parallel ([4a1de30](https://github.com/benletchford/stuffit-rs/commit/4a1de30aeb6d7a1ef6ac3a16afb98d2108c52c2e))
* speed up Arsenic arithmetic/BWT and SIT13 Huffman decoding ([#40](https://github.com/benletchford/stuffit-rs/issues/40)) ([78373b7](https://github.com/benletchford/stuffit-rs/commit/78373b74cf822f1cfe53b34be80156123db64d29))

## [0.4.1](https://github.com/benletchford/stuffit-rs/compare/v0.4.0...v0.4.1) (2026-12-08)


### Bug Fixes

* explain how to preserve extracted resource forks ([02af89a](https://github.com/benletchford/stuffit-rs/commit/02af89aa8595da083f1e66c4d3f44e613399083e))
* report resource fork extraction failures ([e948278](https://github.com/benletchford/stuffit-rs/commit/e94827813934ba685f4b14936a75d36b3b75de92))

## [0.4.0](https://github.com/benletchford/stuffit-rs/compare/v0.3.1...v0.4.0) (2026-10-05)


### Features

* **stuffit:** decode classic InstallerMaker archives ([#34](https://github.com/benletchford/stuffit-rs/issues/34)) ([726cc1b](https://github.com/benletchford/stuffit-rs/commit/726cc1b782b63e937f7289f94867acbc4535e776))

## [0.3.1](https://github.com/benletchford/stuffit-rs/compare/v0.3.0...v0.3.1) (2026-09-25)


### Bug Fixes

* extract classic Icon entries on Windows ([#31](https://github.com/benletchford/stuffit-rs/issues/31)) ([a1a788c](https://github.com/benletchford/stuffit-rs/commit/a1a788c0efee93ee6c2dc3c26e06a2044a3795be))

## [0.3.0](https://github.com/benletchford/stuffit-rs/compare/v0.2.3...v0.3.0) (2026-09-24)


### Features

* support MacBinary-wrapped StuffIt archives ([#29](https://github.com/benletchford/stuffit-rs/issues/29)) ([2a30755](https://github.com/benletchford/stuffit-rs/commit/2a307559282f24e7b98c15e565cb0669cff446d3))


### Bug Fixes

* decode classic StuffIt codebook four accurately ([#25](https://github.com/benletchford/stuffit-rs/issues/25)) ([89766c4](https://github.com/benletchford/stuffit-rs/commit/89766c4bc7ab7fe86b34bc4b583b8d060dd3a9f7))

## [0.2.3](https://github.com/benletchford/stuffit-rs/compare/v0.2.2...v0.2.3) (2026-08-20)


### Bug Fixes

* run-length code Arsenic input before the transform ([#20](https://github.com/benletchford/stuffit-rs/issues/20)) ([b33cba7](https://github.com/benletchford/stuffit-rs/commit/b33cba7a29d358c6633496e0f3284dbd1a24f17f))


### Performance Improvements

* cheaper Arsenic move-to-front and inverse transform ([8486f9f](https://github.com/benletchford/stuffit-rs/commit/8486f9ffc6c62e0fa6ec2bdfd1182df9005056f7))

## [0.2.2](https://github.com/benletchford/stuffit-rs/compare/v0.2.1...v0.2.2) (2026-08-14)


### Bug Fixes

* zero-extend terminal method 13 bit reads ([42b2caf](https://github.com/benletchford/stuffit-rs/commit/42b2caf96de398dd2973a85ca340368c9b7b812e))

## [0.2.1](https://github.com/benletchford/stuffit-rs/compare/v0.2.0...v0.2.1) (2026-08-09)


### Bug Fixes

* make C ABI installation portable to OpenIndiana ([#14](https://github.com/benletchford/stuffit-rs/issues/14)) ([734635d](https://github.com/benletchford/stuffit-rs/commit/734635d8b760a69d26f3c6a10563415f15fb4b57)), closes [#13](https://github.com/benletchford/stuffit-rs/issues/13)

## [0.2.0](https://github.com/benletchford/stuffit-rs/compare/v0.1.8...v0.2.0) (2026-07-09)


### Features

* preserve file and folder timestamps when archiving and extracting ([a8002ab](https://github.com/benletchford/stuffit-rs/commit/a8002ab9842b6607e335d92401fe3ae0da520258)), closes [#11](https://github.com/benletchford/stuffit-rs/issues/11)

## [0.1.8](https://github.com/benletchford/stuffit-rs/compare/v0.1.7...v0.1.8) (2026-07-08)


### Bug Fixes

* add MIT and Apache-2.0 license texts and ship them in release tarballs ([732a25c](https://github.com/benletchford/stuffit-rs/commit/732a25c0456e2736f7076ba476dce94929ced93d))
