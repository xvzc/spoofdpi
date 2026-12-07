# Changelog

## [1.8.2](https://github.com/xvzc/spoofdpi/compare/v1.8.1...v1.8.2) (2026-12-07)


### Bug Fixes

* **http:** relay a CONNECT whose first record is not a Client Hello ([49a79da](https://github.com/xvzc/spoofdpi/commit/49a79da0f1bf9b144cc187ae1f38534ff9850d1a))
* **measure:** report no residual wait when the first probe is answered ([8da0bce](https://github.com/xvzc/spoofdpi/commit/8da0bce337f421b096a4e1392a9c16c9b667b6e3))
* **proto:** read a Client Hello without extensions as one without an SNI ([4408424](https://github.com/xvzc/spoofdpi/commit/440842445c76a8eddc21d176a3e6ba99c80d038c))

## [1.8.1](https://github.com/xvzc/spoofdpi/compare/v1.8.0...v1.8.1) (2026-12-06)


### Bug Fixes

* **dns:** stop retrying non-retryable DoH errors ([#431](https://github.com/xvzc/spoofdpi/issues/431)) ([8f7a0f3](https://github.com/xvzc/spoofdpi/commit/8f7a0f3e242e20e16281d187cc50555cf1355396))

## [1.8.0](https://github.com/xvzc/spoofdpi/compare/v1.7.0...v1.8.0) (2026-12-06)


### Features

* **proxy:** apply per-kind rules in the HTTP and SOCKS5 proxies ([b89c2c6](https://github.com/xvzc/spoofdpi/commit/b89c2c6b7149a5c6e1c1108ca1eb695f1338e595))
* **socks5:** match the server name of QUIC flows sent to a name ([67feca6](https://github.com/xvzc/spoofdpi/commit/67feca644c9f6da481046e997dd4e195a291a128))
* **tun:** apply per-kind rules in TUN mode ([f13118d](https://github.com/xvzc/spoofdpi/commit/f13118d1cde594955e8cc0fe4ee0cfe5a035a780))


### Bug Fixes

* **desync:** let skip turn off fakes in every check that plans for them ([1c67003](https://github.com/xvzc/spoofdpi/commit/1c67003bb59601965e0f37e1e17666418dbb8215))

## [1.7.0](https://github.com/xvzc/spoofdpi/compare/v1.6.1...v1.7.0) (2026-12-05)


### ⚠ BREAKING CHANGES

* **rules:** remove the block option
* **tun:** freebsd-fib has no default; set it to a FIB that only spoofdpi uses.
* **dns:** the cache option is deprecated and ignored.
* **dns:** the qtype option is deprecated and ignored.
* **proxy:** select one rule per connection and UDP destination by priority
* **config:** require positive tcp and udp idle timeouts
* **config:** [policy] and [[policy.overrides]], deprecated since v1.5.0, are now ignored.

### Features

* **capture:** filter PPP and raw links and refuse unknown link types ([62e4f5c](https://github.com/xvzc/spoofdpi/commit/62e4f5cdbf07431c6e64804cc4b6eb13296feeb5))
* **cli:** add the run, livetest and probe subcommands ([2682c5f](https://github.com/xvzc/spoofdpi/commit/2682c5fae0fd7d876dccab6b23baf8a755e074fb))
* **config:** add [desync.quic] and desync.safe-sni ([9953c07](https://github.com/xvzc/spoofdpi/commit/9953c0756ced5a8253051ea6017b82d51f92ae5f))
* **config:** add the ipv6 option and derive the DNS record types from it ([dee9efc](https://github.com/xvzc/spoofdpi/commit/dee9efc33cfd71e3f5f17f85a302e67a6deea945))
* **config:** default udp-idle-timeout to 2 minutes ([6f2dcee](https://github.com/xvzc/spoofdpi/commit/6f2dceea900f0759ef57267d1fb02d372e7db71c))
* **config:** drop support for the [policy] table ([4d8d2d2](https://github.com/xvzc/spoofdpi/commit/4d8d2d223151ac22fab6c38cb3007501646774af))
* **config:** read desync settings from a [desync] section with --desync-* flags ([b3aa55d](https://github.com/xvzc/spoofdpi/commit/b3aa55df787041d3be4223ce7b15d2a27fcae399))
* **config:** rename fake-count to fake-preflight and move the chunk size into split-mode ([d59009b](https://github.com/xvzc/spoofdpi/commit/d59009b1444bd2aae7b62dab5a9a006257c0639f))
* **config:** rename fake-packet to fake-preflight-data ([b3aa55d](https://github.com/xvzc/spoofdpi/commit/b3aa55df787041d3be4223ce7b15d2a27fcae399))
* **config:** rename the https options to tls ([4d8d2d2](https://github.com/xvzc/spoofdpi/commit/4d8d2d223151ac22fab6c38cb3007501646774af))
* **config:** turn ipv6 on by default ([4ba8b95](https://github.com/xvzc/spoofdpi/commit/4ba8b9508340d3c6a352c8203f99f639d19e8ecb))
* deprecate the gateway option and always use the system route ([e0c738b](https://github.com/xvzc/spoofdpi/commit/e0c738bb33e02041180fca4e54806036755c1569))
* **desync:** add fake-stutter and fake-bad-md5sig ([d59009b](https://github.com/xvzc/spoofdpi/commit/d59009b1444bd2aae7b62dab5a9a006257c0639f))
* **desync:** add the fake-seq, fake-ack and syn-ack-timeout options ([4d8d2d2](https://github.com/xvzc/spoofdpi/commit/4d8d2d223151ac22fab6c38cb3007501646774af))
* **desync:** base the fake TTL on the hop count and read it from [desync.fake-ttl] ([4ca4a09](https://github.com/xvzc/spoofdpi/commit/4ca4a09bb09d780745f4754e41f357547e402abf))
* **desync:** build the TLS fake from safe-sni and pick safe-sni at startup ([06328fc](https://github.com/xvzc/spoofdpi/commit/06328fcbd7a74940c4a87d48bf3180c6f16a57e7))
* **desync:** cut preflight fakes where the real Client Hello is cut ([cb9f408](https://github.com/xvzc/spoofdpi/commit/cb9f4082edd19ebbcab90b1bb9243bee24982550))
* **desync:** desync QUIC flows with fake Initials ([9953c07](https://github.com/xvzc/spoofdpi/commit/9953c0756ced5a8253051ea6017b82d51f92ae5f))
* **desync:** learn hop counts per protocol and IP ([5faf381](https://github.com/xvzc/spoofdpi/commit/5faf381269370aa54a4fd912b649573203e9ec7b))
* **desync:** log the SNI with every TLS desync log ([5faf381](https://github.com/xvzc/spoofdpi/commit/5faf381269370aa54a4fd912b649573203e9ec7b))
* **desync:** make fake-stutter send copies of the real segments ([cb9f408](https://github.com/xvzc/spoofdpi/commit/cb9f4082edd19ebbcab90b1bb9243bee24982550))
* **desync:** send fake packets to IPv6 servers in the proxy modes ([0f89279](https://github.com/xvzc/spoofdpi/commit/0f892791ce950cc491790b8738f00d40e680c070))
* **desync:** send fake packets with raw IP sockets on darwin and FreeBSD ([17f77f5](https://github.com/xvzc/spoofdpi/commit/17f77f5c9f31c084db8019e8872045a3d6ccceb0))
* **desync:** send fakes with raw IP sockets on Linux and check each server's route ([62e4f5c](https://github.com/xvzc/spoofdpi/commit/62e4f5cdbf07431c6e64804cc4b6eb13296feeb5))
* **desync:** send fakes with real TCP sequence numbers ([4d8d2d2](https://github.com/xvzc/spoofdpi/commit/4d8d2d223151ac22fab6c38cb3007501646774af))
* **desync:** set the TTL of fake packets with fake-ttl options ([b3aa55d](https://github.com/xvzc/spoofdpi/commit/b3aa55df787041d3be4223ce7b15d2a27fcae399))
* **desync:** turn fake packets off for a family whose capture was lost ([1f4e00a](https://github.com/xvzc/spoofdpi/commit/1f4e00af4bc7d8e9a2a9e5493affc541a61d155b))
* **desync:** use the least of the last 8 hop counts ([26e715c](https://github.com/xvzc/spoofdpi/commit/26e715c73e29e3560720d04586cc728c5a3271ec))
* dial IPv6 link-local destinations with their zone ([dee9efc](https://github.com/xvzc/spoofdpi/commit/dee9efc33cfd71e3f5f17f85a302e67a6deea945))
* discover the IPv4 and IPv6 routes and the egress from the OS ([62e4f5c](https://github.com/xvzc/spoofdpi/commit/62e4f5cdbf07431c6e64804cc4b6eb13296feeb5))
* **dns:** always cache DNS answers, keyed by the DNS options ([dee9efc](https://github.com/xvzc/spoofdpi/commit/dee9efc33cfd71e3f5f17f85a302e67a6deea945))
* **dns:** derive the DNS record types from ipv6 ([dee9efc](https://github.com/xvzc/spoofdpi/commit/dee9efc33cfd71e3f5f17f85a302e67a6deea945))
* **livetest:** check QUIC, take server options and print each case as it finishes ([acbb23e](https://github.com/xvzc/spoofdpi/commit/acbb23ebf0c815ff37ee59c77884f06fe44ed1f5))
* log a TLS alert that answers the Client Hello ([3866a26](https://github.com/xvzc/spoofdpi/commit/3866a2658cb3d14d84973c5c85497cfdc8ffe139))
* **netutil:** dial with Happy Eyeballs (RFC 8305) ([dee9efc](https://github.com/xvzc/spoofdpi/commit/dee9efc33cfd71e3f5f17f85a302e67a6deea945))
* **probe:** check QUIC fake packets and the server's tolerance ([9953c07](https://github.com/xvzc/spoofdpi/commit/9953c0756ced5a8253051ea6017b82d51f92ae5f))
* **probe:** recommend cases and run them with livetest ([acbb23e](https://github.com/xvzc/spoofdpi/commit/acbb23ebf0c815ff37ee59c77884f06fe44ed1f5))
* **rules:** remove the block option ([877ddcd](https://github.com/xvzc/spoofdpi/commit/877ddcdb561bf122d015629bfcbf144964ebc867))
* run on IPv6-only networks and reach IPv4-only sites through NAT64 ([4ba8b95](https://github.com/xvzc/spoofdpi/commit/4ba8b9508340d3c6a352c8203f99f639d19e8ecb))
* **tun:** configure TUN mode without commands and clean up after crashes ([e0c738b](https://github.com/xvzc/spoofdpi/commit/e0c738bb33e02041180fca4e54806036755c1569))
* **tun:** forward IPv6 through the TUN and send IPv6 fakes ([4ba8b95](https://github.com/xvzc/spoofdpi/commit/4ba8b9508340d3c6a352c8203f99f639d19e8ecb))
* **tun:** pick the TUN subnet around existing routes and route out without a gateway ([62e4f5c](https://github.com/xvzc/spoofdpi/commit/62e4f5cdbf07431c6e64804cc4b6eb13296feeb5))
* **tun:** require freebsd-fib for TUN mode on FreeBSD ([e0c738b](https://github.com/xvzc/spoofdpi/commit/e0c738bb33e02041180fca4e54806036755c1569))
* **tun:** route global IPv6 into the TUN when the host has IPv6 egress ([d73cace](https://github.com/xvzc/spoofdpi/commit/d73cace9e921c645f4e81894d73c3d8abe70d8be))


### Bug Fixes

* **app:** restore the network config before the server shuts down ([d73cace](https://github.com/xvzc/spoofdpi/commit/d73cace9e921c645f4e81894d73c3d8abe70d8be))
* **capture:** correct the SYN/ACK filter jump offsets ([76573d5](https://github.com/xvzc/spoofdpi/commit/76573d5eb13a4be40c94713b29ce6a6035d9f862))
* **config:** do not warn that no config file was found with --clean ([6f2dcee](https://github.com/xvzc/spoofdpi/commit/6f2dceea900f0759ef57267d1fb02d372e7db71c))
* **config:** require positive tcp and udp idle timeouts ([596ed17](https://github.com/xvzc/spoofdpi/commit/596ed177ed2740eea5d34f922c9e285855d54ba3))
* correct capture, dialing and address handling ([76573d5](https://github.com/xvzc/spoofdpi/commit/76573d5eb13a4be40c94713b29ce6a6035d9f862))
* **desync:** send UDP fakes on the flow and learn hops from private servers ([d59009b](https://github.com/xvzc/spoofdpi/commit/d59009b1444bd2aae7b62dab5a9a006257c0639f))
* **desync:** split fake packets at the connection's MSS ([d59009b](https://github.com/xvzc/spoofdpi/commit/d59009b1444bd2aae7b62dab5a9a006257c0639f))
* exit when TUN mode cannot set up its network config ([e0c738b](https://github.com/xvzc/spoofdpi/commit/e0c738bb33e02041180fca4e54806036755c1569))
* **http:** keep the bytes a client sends right after its request ([6f2dcee](https://github.com/xvzc/spoofdpi/commit/6f2dceea900f0759ef57267d1fb02d372e7db71c))
* **http:** select rules for every plain HTTP request ([48f34f8](https://github.com/xvzc/spoofdpi/commit/48f34f845759dbf3e08f3c3f90f14e31e739de14))
* **http:** stop after the 403 self-connection reply ([48f34f8](https://github.com/xvzc/spoofdpi/commit/48f34f845759dbf3e08f3c3f90f14e31e739de14))
* **http:** strip the brackets from an IPv6 Host without a port ([76573d5](https://github.com/xvzc/spoofdpi/commit/76573d5eb13a4be40c94713b29ce6a6035d9f862))
* **netconfig:** stop a network command that runs for over 10 seconds ([b7ccfc5](https://github.com/xvzc/spoofdpi/commit/b7ccfc53dc9a006851b0e8bf9c71a623ace9bc08))
* **netutil:** close the losing connections in DialFastest and reject unspecified addresses ([76573d5](https://github.com/xvzc/spoofdpi/commit/76573d5eb13a4be40c94713b29ce6a6035d9f862))
* **proxy:** close clients that send no request in time ([6f2dcee](https://github.com/xvzc/spoofdpi/commit/6f2dceea900f0759ef57267d1fb02d372e7db71c))
* **proxy:** pass a reset of one side of a tunnel on to the other ([acbb23e](https://github.com/xvzc/spoofdpi/commit/acbb23ebf0c815ff37ee59c77884f06fe44ed1f5))
* **proxy:** select one rule per connection and UDP destination by priority ([48f34f8](https://github.com/xvzc/spoofdpi/commit/48f34f845759dbf3e08f3c3f90f14e31e739de14))
* **rule:** match IPv4-mapped CIDR rules as IPv4 ([dee9efc](https://github.com/xvzc/spoofdpi/commit/dee9efc33cfd71e3f5f17f85a302e67a6deea945))
* **server:** back off on accept errors from 5ms up to 1s ([48f34f8](https://github.com/xvzc/spoofdpi/commit/48f34f845759dbf3e08f3c3f90f14e31e739de14))
* **server:** derive the PAC proxy address from the listen address ([76573d5](https://github.com/xvzc/spoofdpi/commit/76573d5eb13a4be40c94713b29ce6a6035d9f862))
* **socks5:** answer CONNECT requests with an empty or one-letter name ([56741c7](https://github.com/xvzc/spoofdpi/commit/56741c7d8f3ef657a0e5d722b9e8f6df90639313))
* **socks5:** apply rules to UDP ASSOCIATE by destination ([596ed17](https://github.com/xvzc/spoofdpi/commit/596ed177ed2740eea5d34f922c9e285855d54ba3))
* **socks5:** bound the BIND wait and drop its watch goroutine ([48f34f8](https://github.com/xvzc/spoofdpi/commit/48f34f845759dbf3e08f3c3f90f14e31e739de14))
* **socks5:** encode IPv6 bind addresses with ATYP 4 ([76573d5](https://github.com/xvzc/spoofdpi/commit/76573d5eb13a4be40c94713b29ce6a6035d9f862))
* **socks5:** reply to a request with an unknown address type ([b3aa55d](https://github.com/xvzc/spoofdpi/commit/b3aa55df787041d3be4223ce7b15d2a27fcae399))
* **socks5:** reply when the requested name does not resolve ([0f89279](https://github.com/xvzc/spoofdpi/commit/0f892791ce950cc491790b8738f00d40e680c070))
* **socks5:** resolve UDP ASSOCIATE names with the main resolver ([dee9efc](https://github.com/xvzc/spoofdpi/commit/dee9efc33cfd71e3f5f17f85a302e67a6deea945))
* **tun:** bring the macOS utun down instead of destroying it on reset ([d73cace](https://github.com/xvzc/spoofdpi/commit/d73cace9e921c645f4e81894d73c3d8abe70d8be))
* **tun:** capture only unmarked traffic on Linux ([e0c738b](https://github.com/xvzc/spoofdpi/commit/e0c738bb33e02041180fca4e54806036755c1569))
* **tun:** give the FreeBSD TUN its /30 instead of a classful /8 ([17f77f5](https://github.com/xvzc/spoofdpi/commit/17f77f5c9f31c084db8019e8872045a3d6ccceb0))
* **tun:** leave the main routing table alone on Linux ([6f2dcee](https://github.com/xvzc/spoofdpi/commit/6f2dceea900f0759ef57267d1fb02d372e7db71c))
* **tun:** relay TCP whose client does not speak first ([6f2dcee](https://github.com/xvzc/spoofdpi/commit/6f2dceea900f0759ef57267d1fb02d372e7db71c))
* **tun:** relay TLS without an SNI instead of closing it ([56741c7](https://github.com/xvzc/spoofdpi/commit/56741c7d8f3ef657a0e5d722b9e8f6df90639313))
* **udp:** relay datagrams whole and drop the ones that cannot be sent ([6f2dcee](https://github.com/xvzc/spoofdpi/commit/6f2dceea900f0759ef57267d1fb02d372e7db71c))


### Performance Improvements

* **cli:** drop the startup delays ([26e715c](https://github.com/xvzc/spoofdpi/commit/26e715c73e29e3560720d04586cc728c5a3271ec))
* **desync:** sample the UDP hop count once a second per destination ([4ca4a09](https://github.com/xvzc/spoofdpi/commit/4ca4a09bb09d780745f4754e41f357547e402abf))
* let Linux splice the proxy relays ([3866a26](https://github.com/xvzc/spoofdpi/commit/3866a2658cb3d14d84973c5c85497cfdc8ffe139))


### Miscellaneous Chores

* release 1.7.0 instead of 2.0.0 ([ba79e30](https://github.com/xvzc/spoofdpi/commit/ba79e308383b4a7e8ff2253a2d75cb4250cf4a59))

## [1.6.1](https://github.com/xvzc/spoofdpi/compare/v1.6.0...v1.6.1) (2026-12-03)


### Bug Fixes

* **deps:** bump golang.org/x/net to v0.60.0 (GO-2026-6610) ([#424](https://github.com/xvzc/spoofdpi/issues/424)) ([7155514](https://github.com/xvzc/spoofdpi/commit/7155514b64ac7deacd6b5d735d3ad6221bfdbbb4))

## [1.6.0](https://github.com/xvzc/spoofdpi/compare/v1.5.6...v1.6.0) (2026-11-18)


### Features

* add --gateway option to override gateway discovery ([e77eca8](https://github.com/xvzc/spoofdpi/commit/e77eca848e57d8bfa963c6826fe5174dc7d2e1f2)), closes [#411](https://github.com/xvzc/spoofdpi/issues/411)


### Bug Fixes

* **packet:** use destination IP for IPv6 fake TCP packets ([f5c913d](https://github.com/xvzc/spoofdpi/commit/f5c913dc2541277825367cb329284971e069e08c))

## [1.5.6](https://github.com/xvzc/spoofdpi/compare/v1.5.5...v1.5.6) (2026-11-17)


### Bug Fixes

* discover default route only when required ([3ffd169](https://github.com/xvzc/spoofdpi/commit/3ffd169f312bfeadff85352b3987de68a9edb500)), closes [#412](https://github.com/xvzc/spoofdpi/issues/412)

## [1.5.5](https://github.com/xvzc/spoofdpi/compare/v1.5.4...v1.5.5) (2026-10-16)


### Bug Fixes

* **network:** quote macOS network service names ([5a4e60b](https://github.com/xvzc/spoofdpi/commit/5a4e60b3eb74390ef66c190861b9414ebec5272e))
* **tui:** recognize Ctrl-C by key type ([82e5eaa](https://github.com/xvzc/spoofdpi/commit/82e5eaa84c31a55a28715c2d19affe39c5bc0339))

## [1.5.4](https://github.com/xvzc/spoofdpi/compare/v1.5.3...v1.5.4) (2026-09-28)


### Bug Fixes

* **config:** derive enum flag usage text from validator values ([ee86fa2](https://github.com/xvzc/spoofdpi/commit/ee86fa21b8d924846b284ead18560b6759c3e37d))

## [1.5.3](https://github.com/xvzc/spoofdpi/compare/v1.5.2...v1.5.3) (2026-05-18)


### Bug Fixes

* **config:** update validation error message domain → domains ([a7383d2](https://github.com/xvzc/spoofdpi/commit/a7383d2c1d7c8e091b70ffb557874907e5a986e6))

## [1.5.2](https://github.com/xvzc/spoofdpi/compare/v1.5.1...v1.5.2) (2026-05-14)


### Bug Fixes

* **config:** preserve defaults when partial TOML sections are present ([0714ed1](https://github.com/xvzc/spoofdpi/commit/0714ed10568b0fb877c303705fb3f97000b99fd8))
* **desync:** sort segment plans before slicing ([f92bac7](https://github.com/xvzc/spoofdpi/commit/f92bac7eb1df4aa9c164509c2babd8786026b296))
* **nix:** update vendorHash for new go modules ([daaa803](https://github.com/xvzc/spoofdpi/commit/daaa8033f69839553c44bafe25d46a3afc0277f5))
* **packet,socks5:** fix BPF load missing in non-Ethernet path and bind timeout handling ([2354354](https://github.com/xvzc/spoofdpi/commit/23543547686f6588684f9b5eb81ca02a30b8d7c5))
* **packet:** restrict sniffer TTL updates to registered destinations ([9e2dc90](https://github.com/xvzc/spoofdpi/commit/9e2dc902fd32f3edbb1d6929ae4030e6a7333fd8))
* **packet:** suppress duplicate ttl sniff logs when nhops is unchanged ([5d68874](https://github.com/xvzc/spoofdpi/commit/5d688745b99f05271ab5f2d5bb3a92794a046b37))
* **socks5:** correct BIND handler implementation ([bbc45d8](https://github.com/xvzc/spoofdpi/commit/bbc45d8d58c02b0bd2812601ecfb44a6bdc7ea51))
* **socks5:** drain accept channel on context cancellation to prevent fd leak ([82d58e7](https://github.com/xvzc/spoofdpi/commit/82d58e771827d05a0097ab120743d5d2a4a7c1c5))
* **tun:** remove host route for gateway on Darwin ([e0cfa04](https://github.com/xvzc/spoofdpi/commit/e0cfa041f2c3cd589ebde77566dd160d6b0b60bc))
* **tun:** return error on non-numeric port in connToDst ([9b7c847](https://github.com/xvzc/spoofdpi/commit/9b7c847b85ef0a8d236e0485d2ae3af80604dce0))

## [1.5.1](https://github.com/xvzc/spoofdpi/compare/v1.5.0...v1.5.1) (2026-05-05)


### Bug Fixes

* **release:** drop bogus mips64 hardfloat suffix from archive names ([e6acdcf](https://github.com/xvzc/spoofdpi/commit/e6acdcf26aecdb5567104f0301267913d921a59d))

## [1.5.0](https://github.com/xvzc/spoofdpi/compare/v1.4.1...v1.5.0) (2026-05-04)


### Features

* **config:** eager-resolve policy overrides at load time ([fc4cafd](https://github.com/xvzc/spoofdpi/commit/fc4cafd3c5ae734a44d4a84cec0a35e314b9f6fd))
* **config:** pretty-print rules in trace logs via per-type MarshalJSON ([c16a9c5](https://github.com/xvzc/spoofdpi/commit/c16a9c5be32539ac0b222481ae4c9f6fc0f9fed1))
* **config:** summarize match domains/addrs and segments as "N items" ([0908cd5](https://github.com/xvzc/spoofdpi/commit/0908cd50c1c950c174d0a67034a154f1b81164bd))
* **server:** register UDP destinations with sniffer for fake-packet TTL ([4c2fb3b](https://github.com/xvzc/spoofdpi/commit/4c2fb3b0e390d8672ac2d338cbf5fe28a5c36362))


### Bug Fixes

* **config:** reset rule https.skip when not explicitly set ([6715b21](https://github.com/xvzc/spoofdpi/commit/6715b21983a732ea1b1734529f64fa1ccfa4ae74))
* **matcher:** resolve duplicate-domain rules by priority ([894b6ae](https://github.com/xvzc/spoofdpi/commit/894b6ae28acddaec89e99d8ba0f63cb56d00cc43))
* **matcher:** tighten conflict error format to avoid escaped quotes ([b5e82df](https://github.com/xvzc/spoofdpi/commit/b5e82dfa80467c1e2a42e12b8d092e7a5d808a30))
* **tui:** keep TUI alive on startup errors so user can read them ([956eb9c](https://github.com/xvzc/spoofdpi/commit/956eb9c5c6409d2bb342bc8fad3383ba8f4a23d4))
* **tui:** preserve log line color across wrapped continuations ([22bac0b](https://github.com/xvzc/spoofdpi/commit/22bac0b922d82d81ea7e6bf449117d23fcc14be6))
* **tui:** switch log wrap from word-wrap to hardwrap ([041cf52](https://github.com/xvzc/spoofdpi/commit/041cf52cb20a3845d1af6e61afc48f5853d5bb4e))
* **tui:** wrap log lines to viewport width ([2b76cde](https://github.com/xvzc/spoofdpi/commit/2b76cde984977a92cdab22dc96f5d209183cc556))

## [1.4.1](https://github.com/xvzc/spoofdpi/compare/v1.4.0...v1.4.1) (2026-05-03)


### Bug Fixes

* **main:** return early when createServer fails to avoid nil-deref on ListenAndServe ([#382](https://github.com/xvzc/spoofdpi/issues/382)) ([2aa53d0](https://github.com/xvzc/spoofdpi/commit/2aa53d091bd20b31f14659fd0a3a8cf216175544))

## [1.4.0](https://github.com/xvzc/spoofdpi/compare/v1.3.1...v1.4.0) (2026-04-29)


### Features

* support TUI mode ([#378](https://github.com/xvzc/spoofdpi/issues/378)) ([b0c489b](https://github.com/xvzc/spoofdpi/commit/b0c489bfebabac6adf2e0028ed9594de150cb22e))
