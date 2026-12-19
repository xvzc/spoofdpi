package inject

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// goldenPayload returns the payload of n bytes the golden packets carry.
func goldenPayload(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + 1)
	}
	return b
}

// goldenPacket is a packet that spoofdpi crafted before TCPPacket and
// UDPPacket existed. The "mapped" cases were crafted from an IPv4-mapped
// 16-byte source and a 4-byte destination, which the caller unmaps.
type goldenPacket struct {
	name       string
	kind       string // "tcp", "tcp-md5" or "udp"
	src, dst   string
	seq, ack   uint32
	hopLimit   uint8
	payloadLen int
	digest     string // hex, for "tcp-md5"
	wantL4     string // hex
}

var goldenPackets = []goldenPacket{
	{
		name: "ipv4/tcp/0",
		kind: "tcp", src: "192.0.2.1:50000", dst: "203.0.113.1:443",
		seq: 0x0, ack: 0x0, hopLimit: 1, payloadLen: 0,
		wantL4: "c35001bb000000000000000050183039bc840000",
	},
	{
		name: "ipv4/tcp/1",
		kind: "tcp", src: "192.0.2.1:65535", dst: "203.0.113.1:1",
		seq: 0x3e8, ack: 0x1388, hopLimit: 1, payloadLen: 1,
		wantL4: "ffff0001000003e80000138850183039691e000001",
	},
	{
		name: "ipv4/tcp/7",
		kind: "tcp", src: "192.0.2.1:50000", dst: "203.0.113.1:443",
		seq: 0xffffffff, ack: 0xffffffff, hopLimit: 255, payloadLen: 7,
		wantL4: "c35001bbffffffffffffffff50183039643b000001080f161d242b",
	},
	{
		name:       "ipv4/tcp-md5/0",
		kind:       "tcp-md5",
		src:        "192.0.2.1:65535",
		dst:        "203.0.113.1:1",
		seq:        0x12345678,
		ack:        0xffffffff,
		hopLimit:   255,
		payloadLen: 0,
		digest:     "5cc6ced5ab21eb6bee32d0ea24c622b1",
		wantL4:     "ffff000112345678ffffffffa0183039ebfc0000010113125cc6ced5ab21eb6bee32d0ea24c622b1",
	},
	{
		name:       "ipv4/tcp-md5/1",
		kind:       "tcp-md5",
		src:        "192.0.2.1:50000",
		dst:        "203.0.113.1:443",
		seq:        0x0,
		ack:        0x0,
		hopLimit:   1,
		payloadLen: 1,
		digest:     "0297c48b9bed8d1a3c4634d33302924b",
		wantL4:     "c35001bb0000000000000000a018303930ca0000010113120297c48b9bed8d1a3c4634d33302924b01",
	},
	{
		name:       "ipv4/tcp-md5/7",
		kind:       "tcp-md5",
		src:        "192.0.2.1:65535",
		dst:        "203.0.113.1:1",
		seq:        0x3e8,
		ack:        0x1388,
		hopLimit:   1,
		payloadLen: 7,
		digest:     "28accb9256acf5bbf867cb101d6a336c",
		wantL4:     "ffff0001000003e800001388a018303958b800000101131228accb9256acf5bbf867cb101d6a336c01080f161d242b",
	},
	{
		name: "ipv4/udp/0",
		kind: "udp", src: "192.0.2.1:50000", dst: "203.0.113.1:443",
		seq: 0x0, ack: 0x0, hopLimit: 255, payloadLen: 0,
		wantL4: "c35001bb00083ccf",
	},
	{
		name: "ipv4/udp/1",
		kind: "udp", src: "192.0.2.1:65535", dst: "203.0.113.1:1",
		seq: 0x0, ack: 0x0, hopLimit: 255, payloadLen: 1,
		wantL4: "ffff0001000900d801",
	},
	{
		name: "ipv4/udp/7",
		kind: "udp", src: "192.0.2.1:50000", dst: "203.0.113.1:443",
		seq: 0x0, ack: 0x0, hopLimit: 1, payloadLen: 7,
		wantL4: "c35001bb000fe47e01080f161d242b",
	},
	{
		name: "ipv6/tcp/0",
		kind: "tcp", src: "[2001:db8::1]:65535", dst: "[2001:db8::2]:1",
		seq: 0x3e8, ack: 0x1388, hopLimit: 1, payloadLen: 0,
		wantL4: "ffff0001000003e800001388501830390cae0000",
	},
	{
		name: "ipv6/tcp/1",
		kind: "tcp", src: "[2001:db8::1]:50000", dst: "[2001:db8::2]:443",
		seq: 0xffffffff, ack: 0xffffffff, hopLimit: 255, payloadLen: 1,
		wantL4: "c35001bbffffffffffffffff501830395e12000001",
	},
	{
		name: "ipv6/tcp/7",
		kind: "tcp", src: "[2001:db8::1]:65535", dst: "[2001:db8::2]:1",
		seq: 0x12345678, ack: 0xffffffff, hopLimit: 255, payloadLen: 7,
		wantL4: "ffff000112345678ffffffff501830396328000001080f161d242b",
	},
	{
		name:       "ipv6/tcp-md5/0",
		kind:       "tcp-md5",
		src:        "[2001:db8::1]:50000",
		dst:        "[2001:db8::2]:443",
		seq:        0x0,
		ack:        0x0,
		hopLimit:   1,
		payloadLen: 0,
		digest:     "a1b77ae80209e18c92c444026643cf8a",
		wantL4:     "c35001bb0000000000000000a0183039ee20000001011312a1b77ae80209e18c92c444026643cf8a",
	},
	{
		name:       "ipv6/tcp-md5/1",
		kind:       "tcp-md5",
		src:        "[2001:db8::1]:65535",
		dst:        "[2001:db8::2]:1",
		seq:        0x3e8,
		ack:        0x1388,
		hopLimit:   1,
		payloadLen: 1,
		digest:     "d3b8e86702c9cad723dc60e9bb61f082",
		wantL4:     "ffff0001000003e800001388a0183039ed19000001011312d3b8e86702c9cad723dc60e9bb61f08201",
	},
	{
		name:       "ipv6/tcp-md5/7",
		kind:       "tcp-md5",
		src:        "[2001:db8::1]:50000",
		dst:        "[2001:db8::2]:443",
		seq:        0xffffffff,
		ack:        0xffffffff,
		hopLimit:   255,
		payloadLen: 7,
		digest:     "cccc95cefd6ea81d3e47dd5e476407c6",
		wantL4:     "c35001bbffffffffffffffffa01830392faa000001011312cccc95cefd6ea81d3e47dd5e476407c601080f161d242b",
	},
	{
		name: "ipv6/udp/0",
		kind: "udp", src: "[2001:db8::1]:65535", dst: "[2001:db8::2]:1",
		seq: 0x0, ack: 0x0, hopLimit: 255, payloadLen: 0,
		wantL4: "ffff00010008a468",
	},
	{
		name: "ipv6/udp/1",
		kind: "udp", src: "[2001:db8::1]:50000", dst: "[2001:db8::2]:443",
		seq: 0x0, ack: 0x0, hopLimit: 1, payloadLen: 1,
		wantL4: "c35001bb0009de5b01",
	},
	{
		name: "ipv6/udp/7",
		kind: "udp", src: "[2001:db8::1]:65535", dst: "[2001:db8::2]:1",
		seq: 0x0, ack: 0x0, hopLimit: 1, payloadLen: 7,
		wantL4: "ffff0001000f4c1801080f161d242b",
	},
	{
		name: "mapped/tcp/0",
		kind: "tcp", src: "192.0.2.1:50000", dst: "203.0.113.1:443",
		seq: 0xffffffff, ack: 0xffffffff, hopLimit: 255, payloadLen: 0,
		wantL4: "c35001bbffffffffffffffff50183039bc840000",
	},
	{
		name: "mapped/tcp/1",
		kind: "tcp", src: "192.0.2.1:65535", dst: "203.0.113.1:1",
		seq: 0x12345678, ack: 0xffffffff, hopLimit: 255, payloadLen: 1,
		wantL4: "ffff000112345678ffffffff5018303917e2000001",
	},
	{
		name: "mapped/tcp/7",
		kind: "tcp", src: "192.0.2.1:50000", dst: "203.0.113.1:443",
		seq: 0x0, ack: 0x0, hopLimit: 1, payloadLen: 7,
		wantL4: "c35001bb000000000000000050183039643b000001080f161d242b",
	},
	{
		name:       "mapped/tcp-md5/0",
		kind:       "tcp-md5",
		src:        "192.0.2.1:65535",
		dst:        "203.0.113.1:1",
		seq:        0x3e8,
		ack:        0x1388,
		hopLimit:   1,
		payloadLen: 0,
		digest:     "9fdf162c63a01a367e34163fa1fe8ebe",
		wantL4:     "ffff0001000003e800001388a01830390ce50000010113129fdf162c63a01a367e34163fa1fe8ebe",
	},
	{
		name:       "mapped/tcp-md5/1",
		kind:       "tcp-md5",
		src:        "192.0.2.1:50000",
		dst:        "203.0.113.1:443",
		seq:        0xffffffff,
		ack:        0xffffffff,
		hopLimit:   255,
		payloadLen: 1,
		digest:     "311bdad72f2bb0893dae3709a9dd3014",
		wantL4:     "c35001bbffffffffffffffffa01830391d0b000001011312311bdad72f2bb0893dae3709a9dd301401",
	},
	{
		name:       "mapped/tcp-md5/7",
		kind:       "tcp-md5",
		src:        "192.0.2.1:65535",
		dst:        "203.0.113.1:1",
		seq:        0x12345678,
		ack:        0xffffffff,
		hopLimit:   255,
		payloadLen: 7,
		digest:     "fd45c07be82684a9817d8da63245d82e",
		wantL4:     "ffff000112345678ffffffffa01830391848000001011312fd45c07be82684a9817d8da63245d82e01080f161d242b",
	},
	{
		name: "mapped/udp/0",
		kind: "udp", src: "192.0.2.1:50000", dst: "203.0.113.1:443",
		seq: 0x0, ack: 0x0, hopLimit: 1, payloadLen: 0,
		wantL4: "c35001bb00083ccf",
	},
	{
		name: "mapped/udp/1",
		kind: "udp", src: "192.0.2.1:65535", dst: "203.0.113.1:1",
		seq: 0x0, ack: 0x0, hopLimit: 1, payloadLen: 1,
		wantL4: "ffff0001000900d801",
	},
	{
		name: "mapped/udp/7",
		kind: "udp", src: "192.0.2.1:50000", dst: "203.0.113.1:443",
		seq: 0x0, ack: 0x0, hopLimit: 255, payloadLen: 7,
		wantL4: "c35001bb000fe47e01080f161d242b",
	},
	{
		name:       "ipv4/tcp/1200",
		kind:       "tcp",
		src:        "192.0.2.1:65535",
		dst:        "203.0.113.1:1",
		seq:        0x12345678,
		ack:        0xffffffff,
		hopLimit:   255,
		payloadLen: 1200,
		wantL4:     "ffff000112345678ffffffff501830393aef000001080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3ca",
	},
	{
		name:       "ipv6/tcp-md5/1200",
		kind:       "tcp-md5",
		src:        "[2001:db8::1]:50000",
		dst:        "[2001:db8::2]:443",
		seq:        0x0,
		ack:        0x0,
		hopLimit:   1,
		payloadLen: 1200,
		digest:     "bc6ddc490b81f1f5381fc86b6530dfc6",
		wantL4:     "c35001bb0000000000000000a01830394147000001011312bc6ddc490b81f1f5381fc86b6530dfc601080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3ca",
	},
	{
		name:       "mapped/udp/1200",
		kind:       "udp",
		src:        "192.0.2.1:65535",
		dst:        "203.0.113.1:1",
		seq:        0x0,
		ack:        0x0,
		hopLimit:   1,
		payloadLen: 1200,
		wantL4:     "ffff000104b81f3601080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3ca",
	},
}

func TestTCPPacket_Golden(t *testing.T) {
	for _, tc := range goldenPackets {
		if tc.kind == "udp" {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			seg := TCPSegment{
				Src:      netip.MustParseAddrPort(tc.src),
				Dst:      netip.MustParseAddrPort(tc.dst),
				Seq:      tc.seq,
				Ack:      tc.ack,
				HopLimit: tc.hopLimit,
				Payload:  goldenPayload(tc.payloadLen),
			}
			if tc.kind == "tcp-md5" {
				var digest [MD5SigDigestLen]byte
				_, err := hex.Decode(digest[:], []byte(tc.digest))
				require.NoError(t, err)
				seg.MD5Sig = &digest
			}

			p, err := TCPPacket(seg)
			require.NoError(t, err)
			assert.Equal(t, seg.Src.Addr(), p.Src)
			assert.Equal(t, seg.Dst.Addr(), p.Dst)
			assert.Equal(t, uint8(6), p.Proto)
			assert.Equal(t, tc.hopLimit, p.HopLimit)
			assert.Equal(t, tc.wantL4, hex.EncodeToString(p.L4))
		})
	}
}

func TestUDPPacket_Golden(t *testing.T) {
	for _, tc := range goldenPackets {
		if tc.kind != "udp" {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			d := UDPDatagram{
				Src:      netip.MustParseAddrPort(tc.src),
				Dst:      netip.MustParseAddrPort(tc.dst),
				HopLimit: tc.hopLimit,
				Payload:  goldenPayload(tc.payloadLen),
			}

			p, err := UDPPacket(d)
			require.NoError(t, err)
			assert.Equal(t, d.Src.Addr(), p.Src)
			assert.Equal(t, d.Dst.Addr(), p.Dst)
			assert.Equal(t, uint8(17), p.Proto)
			assert.Equal(t, tc.hopLimit, p.HopLimit)
			assert.Equal(t, tc.wantL4, hex.EncodeToString(p.L4))
		})
	}
}

func TestTCPPacket(t *testing.T) {
	digest := [MD5SigDigestLen]byte{
		1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
	}
	for name, addrs := range familyAddrPorts {
		t.Run(name, func(t *testing.T) {
			seg := TCPSegment{
				Src:      netip.MustParseAddrPort(addrs[0]),
				Dst:      netip.MustParseAddrPort(addrs[1]),
				Seq:      1000,
				Ack:      5000,
				HopLimit: 8,
				Payload:  []byte("payload"),
			}

			t.Run("without md5 signature", func(t *testing.T) {
				p, err := TCPPacket(seg)
				require.NoError(t, err)
				assert.True(t, l4ChecksumValid(p))
				tcp := decodeTCP(t, p)
				assert.Equal(t, uint8(5), tcp.DataOffset)
				assert.Empty(t, tcp.Options)
				assert.Len(t, p.L4, 20+len("payload"))
			})

			t.Run("with md5 signature", func(t *testing.T) {
				seg := seg
				seg.MD5Sig = &digest
				p, err := TCPPacket(seg)
				require.NoError(t, err)
				assert.True(t, l4ChecksumValid(p))
				tcp := decodeTCP(t, p)
				assert.Equal(t, uint8((20+MD5SigOptionLen)/4), tcp.DataOffset,
					"header grows by MD5SigOptionLen")
				require.Len(t, tcp.Options, 3)
				assert.Equal(t, layers.TCPOptionKind(layers.TCPOptionKindNop),
					tcp.Options[0].OptionType)
				assert.Equal(t, layers.TCPOptionKind(layers.TCPOptionKindNop),
					tcp.Options[1].OptionType)
				md5 := tcp.Options[2]
				assert.Equal(t, layers.TCPOptionKind(19), md5.OptionType)
				assert.Equal(t, uint8(18), md5.OptionLength)
				assert.Equal(t, digest[:], md5.OptionData)
				assert.Len(t, p.L4, 20+MD5SigOptionLen+len("payload"))
			})
		})
	}
}

func TestTCPPacketFrom(t *testing.T) {
	// A header as captured: ACK|PSH, timestamps, SACK-permitted and NOPs,
	// with a checksum that is not the one of the rebuilt packet.
	captured, err := hex.DecodeString(
		"c35001bb1111111122222222901801f6abcd0000" +
			"0101080a0000000100000002" + "04020101",
	)
	require.NoError(t, err)
	decode := func() *layers.TCP {
		pkt := gopacket.NewPacket(captured, layers.LayerTypeTCP, gopacket.Default)
		tcp, ok := pkt.Layer(layers.LayerTypeTCP).(*layers.TCP)
		require.True(t, ok)
		return tcp
	}
	payload := []byte("real client hello")

	for name, addrs := range familyAddrPorts {
		t.Run(name, func(t *testing.T) {
			src := netip.MustParseAddrPort(addrs[0]).Addr()
			dst := netip.MustParseAddrPort(addrs[1]).Addr()
			tcp := decode()
			tcp.Seq = 0x33333333

			p, err := TCPPacketFrom(src, dst, 64, tcp, payload)
			require.NoError(t, err)

			assert.Equal(t, src, p.Src)
			assert.Equal(t, dst, p.Dst)
			assert.Equal(t, uint8(6), p.Proto)
			assert.Equal(t, uint8(64), p.HopLimit, "the hop limit is the one given")
			assert.True(t, l4ChecksumValid(p))

			const headerLen = 36
			require.Len(t, p.L4, headerLen+len(payload))
			assert.Equal(t, payload, p.L4[headerLen:])
			assert.Equal(t, uint32(0x33333333), binary.BigEndian.Uint32(p.L4[4:]))
			// Everything but the sequence number and the checksum is kept.
			assert.Equal(t, captured[:4], p.L4[:4])
			assert.Equal(t, captured[8:16], p.L4[8:16])
			assert.Equal(t, captured[18:], p.L4[18:headerLen])

			assert.Equal(t, uint16(0xabcd), tcp.Checksum, "the caller's header is kept")
			assert.Equal(t, uint32(0x33333333), tcp.Seq)
			assert.Equal(t, decode().Options, tcp.Options)
		})
	}

	t.Run("ipv4-mapped addresses", func(t *testing.T) {
		p, err := TCPPacketFrom(
			netip.MustParseAddr("::ffff:192.0.2.1"),
			netip.MustParseAddr("::ffff:203.0.113.1"),
			8, decode(), payload,
		)
		require.NoError(t, err)
		assert.Equal(t, netip.MustParseAddr("192.0.2.1"), p.Src)
		assert.Equal(t, netip.MustParseAddr("203.0.113.1"), p.Dst)
		assert.True(t, l4ChecksumValid(p))
	})

	t.Run("families differ", func(t *testing.T) {
		_, err := TCPPacketFrom(
			netip.MustParseAddr("192.0.2.1"),
			netip.MustParseAddr("2001:db8::2"),
			8, decode(), payload,
		)
		require.ErrorContains(t, err, "differ in family")
	})
}

// decodeTCP decodes the TCP segment of p and checks the fields every
// segment carries.
func decodeTCP(t *testing.T, p Packet) *layers.TCP {
	t.Helper()
	assert.Equal(t, uint8(6), p.Proto)
	assert.Equal(t, uint8(8), p.HopLimit)
	pkt := gopacket.NewPacket(p.L4, layers.LayerTypeTCP, gopacket.Default)
	tcp, ok := pkt.Layer(layers.LayerTypeTCP).(*layers.TCP)
	require.True(t, ok)
	assert.Equal(t, layers.TCPPort(50000), tcp.SrcPort)
	assert.Equal(t, layers.TCPPort(443), tcp.DstPort)
	assert.Equal(t, uint32(1000), tcp.Seq)
	assert.Equal(t, uint32(5000), tcp.Ack)
	assert.True(t, tcp.PSH)
	assert.True(t, tcp.ACK)
	assert.False(t, tcp.SYN || tcp.FIN || tcp.RST || tcp.URG)
	assert.Equal(t, uint16(12345), tcp.Window)
	assert.Equal(t, []byte("payload"), tcp.Payload)
	return tcp
}

func TestUDPPacket(t *testing.T) {
	for name, addrs := range familyAddrPorts {
		t.Run(name, func(t *testing.T) {
			p, err := UDPPacket(UDPDatagram{
				Src:      netip.MustParseAddrPort(addrs[0]),
				Dst:      netip.MustParseAddrPort(addrs[1]),
				HopLimit: 5,
				Payload:  []byte("quic"),
			})
			require.NoError(t, err)
			assert.Equal(t, netip.MustParseAddrPort(addrs[0]).Addr(), p.Src)
			assert.Equal(t, netip.MustParseAddrPort(addrs[1]).Addr(), p.Dst)
			assert.Equal(t, uint8(17), p.Proto)
			assert.Equal(t, uint8(5), p.HopLimit)
			assert.True(t, l4ChecksumValid(p))

			pkt := gopacket.NewPacket(p.L4, layers.LayerTypeUDP, gopacket.Default)
			udp, ok := pkt.Layer(layers.LayerTypeUDP).(*layers.UDP)
			require.True(t, ok)
			assert.Equal(t, layers.UDPPort(50000), udp.SrcPort)
			assert.Equal(t, layers.UDPPort(443), udp.DstPort)
			assert.Equal(t, uint16(8+len("quic")), udp.Length)
			assert.Equal(t, []byte("quic"), udp.Payload)
		})
	}
}

func TestTCPPacket_Errors(t *testing.T) {
	v4 := netip.MustParseAddrPort("192.0.2.1:50000")
	v6 := netip.MustParseAddrPort("[2001:db8::2]:443")
	mapped := netip.MustParseAddrPort("[::ffff:203.0.113.1]:443")
	tcs := []struct {
		name     string
		src, dst netip.AddrPort
		want     string
	}{
		{name: "invalid source", dst: v4, want: "invalid addresses"},
		{name: "invalid destination", src: v4, want: "invalid addresses"},
		{name: "families differ", src: v4, dst: v6, want: "differ in family"},
		{
			name: "ipv4-mapped destination",
			src:  v4,
			dst:  mapped,
			want: "differ in family",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			_, err := TCPPacket(TCPSegment{Src: tc.src, Dst: tc.dst, HopLimit: 8})
			require.ErrorContains(t, err, tc.want)
			_, err = UDPPacket(UDPDatagram{Src: tc.src, Dst: tc.dst, HopLimit: 8})
			require.ErrorContains(t, err, tc.want)
		})
	}
}
