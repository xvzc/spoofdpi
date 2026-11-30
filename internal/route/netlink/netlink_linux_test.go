package netlink

import (
	"errors"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

// TestConstants_MatchOS checks the constants that netlink.go and link.go
// keep for every OS against the Linux definitions.
func TestConstants_MatchOS(t *testing.T) {
	assert.Equal(t, unix.SizeofNlMsghdr, nlmsgHdrLen)
	assert.Equal(t, unix.NLMSG_ERROR, nlmsgError)
	assert.Equal(t, unix.NLMSG_DONE, nlmsgDone)
	assert.Equal(t, unix.NLM_F_REQUEST, nlmFRequest)
	assert.Equal(t, unix.NLM_F_DUMP, nlmFDump)
	assert.Equal(t, unix.NLM_F_DUMP_INTR, nlmFDumpIntr)
	assert.Equal(t, ^(unix.NLA_F_NESTED|unix.NLA_F_NET_BYTEORDER)&0xffff, nlaTypeMask)

	assert.Equal(t, unix.RTM_NEWROUTE, rtmNewRoute)
	assert.Equal(t, unix.RTM_GETROUTE, rtmGetRoute)
	assert.Equal(t, unix.SizeofRtMsg, rtmsgLen)
	assert.Equal(t, unix.RTM_F_LOOKUP_TABLE, rtmFLookupTable)
	assert.Equal(t, unix.RTM_F_FIB_MATCH, rtmFFibMatch)

	assert.Equal(t, unix.RTA_DST, rtaDst)
	assert.Equal(t, unix.RTA_OIF, rtaOif)
	assert.Equal(t, unix.RTA_GATEWAY, rtaGateway)
	assert.Equal(t, unix.RTA_PREFSRC, rtaPrefsrc)
	assert.Equal(t, unix.RTA_MULTIPATH, rtaMultipath)
	assert.Equal(t, unix.RTA_TABLE, rtaTable)
	assert.Equal(t, unix.RTA_VIA, rtaVia)

	assert.Equal(t, unix.RTN_UNICAST, rtnUnicast)
	assert.Equal(t, unix.RTN_BLACKHOLE, rtnBlackhole)
	assert.Equal(t, unix.RTN_UNREACHABLE, rtnUnreachable)
	assert.Equal(t, unix.RTN_PROHIBIT, rtnProhibit)
	assert.Equal(t, unix.RTN_THROW, rtnThrow)

	assert.Equal(t, unix.AF_INET, linuxAFInet)
	assert.Equal(t, unix.AF_INET6, linuxAFInet6)

	assert.Equal(t, unix.RTM_NEWLINK, rtmNewLink)
	assert.Equal(t, unix.RTM_GETLINK, rtmGetLink)
	assert.Equal(t, unix.SizeofIfInfomsg, ifinfomsgLen)
	assert.Equal(t, unix.IFLA_IFNAME, iflaIfname)
	assert.Equal(t, unix.IFLA_LINKINFO, iflaLinkinfo)
	assert.Equal(t, unix.IFLA_INFO_KIND, iflaInfoKind)
	assert.Equal(t, unix.IFF_LOOPBACK, iffLoopback)
	assert.Equal(t, unix.IFF_POINTOPOINT, iffPointopoint)
	assert.Equal(t, unix.ARPHRD_ETHER, arphrdEther)
	assert.Equal(t, unix.ARPHRD_PPP, arphrdPPP)
	assert.Equal(t, unix.ARPHRD_RAWIP, arphrdRawIP)
	assert.Equal(t, unix.ARPHRD_TUNNEL, arphrdTunnel)
	assert.Equal(t, unix.ARPHRD_TUNNEL6, arphrdTunnel6)
	assert.Equal(t, unix.ARPHRD_LOOPBACK, arphrdLoopback)
	assert.Equal(t, unix.ARPHRD_SIT, arphrdSit)
	assert.Equal(t, unix.ARPHRD_IPGRE, arphrdIPGRE)
	assert.Equal(t, unix.ARPHRD_NONE, arphrdNone)

	assert.Equal(t, syscall.EACCES, syscall.Errno(linuxEACCES))
	assert.Equal(t, syscall.EINVAL, syscall.Errno(linuxEINVAL))
	assert.Equal(t, syscall.ENETUNREACH, syscall.Errno(linuxENETUNREACH))
	assert.Equal(t, syscall.EHOSTUNREACH, syscall.Errno(linuxEHOSTUNREACH))
}

// TestModifyConstants_MatchOS checks the constants of the requests that
// change addresses, links, routes and rules against the Linux definitions.
// x/sys/unix has neither fib_rule_hdr, whose 12 bytes are family, dst_len,
// src_len, tos, table, res1, res2, action and a u32 of flags, nor
// RTA_NH_ID, which is 30.
func TestModifyConstants_MatchOS(t *testing.T) {
	assert.Equal(t, unix.NLM_F_ACK, nlmFAck)
	assert.Equal(t, unix.NLM_F_EXCL, nlmFExcl)
	assert.Equal(t, unix.NLM_F_CREATE, nlmFCreate)

	assert.Equal(t, unix.RTM_NEWADDR, rtmNewAddr)
	assert.Equal(t, unix.RTM_DELADDR, rtmDelAddr)
	assert.Equal(t, unix.RTM_DELROUTE, rtmDelRoute)
	assert.Equal(t, unix.SizeofIfAddrmsg, ifaddrmsgLen)
	assert.Equal(t, unix.IFA_ADDRESS, ifaAddress)
	assert.Equal(t, unix.IFA_LOCAL, ifaLocal)
	assert.Equal(t, unix.IFF_UP, iffUp)
	assert.Equal(t, unix.NLA_F_NESTED, nlaFNested)
	assert.Equal(t, unix.IFLA_AF_SPEC, iflaAfSpec)
	assert.Equal(t, unix.IFLA_INET6_ADDR_GEN_MODE, iflaInet6AddrGenMode)

	assert.Equal(t, unix.RTA_PRIORITY, rtaPriority)
	assert.Equal(t, unix.RT_SCOPE_NOWHERE, rtScopeNowhere)

	assert.Equal(t, unix.RTM_NEWRULE, rtmNewRule)
	assert.Equal(t, unix.RTM_DELRULE, rtmDelRule)
	assert.Equal(t, unix.RTM_GETRULE, rtmGetRule)
	assert.Equal(t, unix.FRA_SRC, fraSrc)
	assert.Equal(t, unix.FRA_PRIORITY, fraPriority)
	assert.Equal(t, unix.FRA_FWMARK, fraFwmark)
	assert.Equal(t, unix.FRA_SUPPRESS_PREFIXLEN, fraSuppressPrefixlen)
	assert.Equal(t, unix.FRA_TABLE, fraTable)
	assert.Equal(t, unix.FRA_FWMASK, fraFwmask)
	assert.Equal(t, unix.FRA_PROTOCOL, fraProtocol)
	assert.Equal(t, unix.FR_ACT_TO_TBL, frActToTbl)
	assert.Equal(t, unix.FIB_RULE_INVERT, fibRuleInvert)
}

// TestMessageError_Errno checks that the error of an NLMSG_ERROR wraps the
// kernel's errno, so that callers can test it with errors.Is against the
// syscall constants, as tables.IsNotExist does.
func TestMessageError_Errno(t *testing.T) {
	for _, errno := range []syscall.Errno{
		syscall.ESRCH, syscall.ENOENT, syscall.EEXIST, syscall.EADDRNOTAVAIL, syscall.ENODEV,
	} {
		err := messageError(message{data: nlErrorPayload(int32(errno))})
		assert.True(t, errors.Is(err, errno), errno)
		assert.EqualError(t, err, "netlink: "+errno.Error())
	}
}
