package config

import (
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog"
)

// ┌─────────────────┐
// │ APP OPTIONS     │
// └─────────────────┘

var availableLogLevelValues = []string{
	"info",
	"warn",
	"trace",
	"error",
	"debug",
	"disabled",
}

type AppOptions struct {
	NoTUI                bool          `toml:"no-tui"`
	LogLevel             zerolog.Level `toml:"log-level"`
	Silent               bool          `toml:"silent"`
	AutoConfigureNetwork bool          `toml:"auto-configure-network"`
	Mode                 AppModeType   `toml:"mode"`
	ListenAddr           net.TCPAddr   `toml:"listen-addr"`
	// FreebsdFIB is the FIB of spoofdpi's own traffic in tun mode on
	// FreeBSD (1-15), or 0 when it is not set. It is required there.
	FreebsdFIB int `toml:"freebsd-fib"`
}

func (o *AppOptions) UnmarshalTOML(data any) (err error) {
	m, ok := data.(map[string]any)
	if !ok {
		return fmt.Errorf("non-table type general config")
	}

	if p := findFrom(m, "no-tui", parseBoolFn(), &err); isOk(p, err) {
		o.NoTUI = *p
	}
	if p := findFrom(m, "silent", parseBoolFn(), &err); isOk(p, err) {
		o.Silent = *p
	}
	if p := findFrom(m, "auto-configure-network", parseBoolFn(), &err); isOk(p, err) {
		o.AutoConfigureNetwork = *p
	}
	if p := findFrom(m, "log-level", parseStringFn(checkLogLevel), &err); isOk(p, err) {
		o.LogLevel = MustParseLogLevel(*p)
	}
	if p := findFrom(m, "mode", parseStringFn(checkAppMode), &err); isOk(p, err) {
		o.Mode = MustParseServerModeType(*p)
	}
	if p := findFrom(m, "listen-addr", parseStringFn(checkHostPort), &err); isOk(p, err) {
		o.ListenAddr = MustParseTCPAddr(*p)
	}
	if p := findFrom(
		m,
		"freebsd-fib",
		parseIntFn[int](checkFreeBSDFibID),
		&err,
	); isOk(
		p,
		err,
	) {
		o.FreebsdFIB = *p
	}

	return err
}

// ┌──────────────┐
// │ APP MODE     │
// └──────────────┘

type AppModeType int

const (
	AppModeHTTP AppModeType = iota
	AppModeSOCKS5
	AppModeTUN
	AppModeIntercept
)

// appModeNames holds the name of every app mode, indexed by AppModeType.
// The experimental intercept mode comes last so that
// availableAppModeValues, which the usage and the help show, can leave it
// out while the parsers still accept it.
var appModeNames = []string{"http", "socks5", "tun", "intercept"}

var availableAppModeValues = appModeNames[:AppModeIntercept]

func (t AppModeType) String() string {
	return appModeNames[t]
}

func (t AppModeType) MarshalText() ([]byte, error) {
	return []byte(t.String()), nil
}

// ┌────────────────────┐
// │ CONNECTION OPTIONS │
// └────────────────────┘

type ConnOptions struct {
	TCPTimeout     time.Duration `toml:"tcp-timeout"`
	UDPIdleTimeout time.Duration `toml:"udp-idle-timeout"`
	// IPFamilies holds the families of the addresses that a connection may
	// use.
	IPFamilies IPFamily `toml:"ip-families"`
}

// MarshalJSON renders durations via String() (e.g. "10s") instead of
// raw nanoseconds so trace logs are readable.
func (o ConnOptions) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		TCPTimeout     string   `json:"tcp-timeout"`
		UDPIdleTimeout string   `json:"udp-idle-timeout"`
		IPFamilies     []string `json:"ip-families"`
	}{
		TCPTimeout:     o.TCPTimeout.String(),
		UDPIdleTimeout: o.UDPIdleTimeout.String(),
		IPFamilies:     o.IPFamilies.Strings(),
	})
}

// ConnPatch holds the conn options that one layer sets: the [conn] table, the
// flags or a [[conn.rules]] entry. A nil field is unset. Each field mirrors
// the ConnOptions field of the same name and tag.
type ConnPatch struct {
	TCPTimeout     *time.Duration `toml:"tcp-timeout"`
	UDPIdleTimeout *time.Duration `toml:"udp-idle-timeout"`
	IPFamilies     *IPFamily      `toml:"ip-families"`
}

// ApplyTo sets each option of o that p sets.
func (p *ConnPatch) ApplyTo(o *ConnOptions) {
	if p.TCPTimeout != nil {
		o.TCPTimeout = *p.TCPTimeout
	}
	if p.UDPIdleTimeout != nil {
		o.UDPIdleTimeout = *p.UDPIdleTimeout
	}
	if p.IPFamilies != nil {
		o.IPFamilies = *p.IPFamilies
	}
}

// setKeys returns the key of each option that p sets.
func (p *ConnPatch) setKeys() []string {
	var keys []string
	set := func(isSet bool, key string) {
		if isSet {
			keys = append(keys, key)
		}
	}
	set(p.TCPTimeout != nil, "tcp-timeout")
	set(p.UDPIdleTimeout != nil, "udp-idle-timeout")
	set(p.IPFamilies != nil, "ip-families")
	return keys
}

// UnmarshalTOML sets the options of the keys that the [conn] table data has.
func (p *ConnPatch) UnmarshalTOML(data any) (err error) {
	v, ok := data.(map[string]any)
	if !ok {
		return fmt.Errorf("non-table type conn config")
	}

	p.TCPTimeout = mapPtr(
		findFrom(v, "tcp-timeout", parseIntFn[uint32](checkConnTimeout), &err),
		millis[uint32],
	)
	p.UDPIdleTimeout = mapPtr(
		findFrom(v, "udp-idle-timeout", parseIntFn[uint32](checkConnTimeout), &err),
		millis[uint32],
	)
	p.IPFamilies = findFrom(v, "ip-families", parseIPFamilyList, &err)

	return err
}

// ┌───────────┐
// │ IP FAMILY │
// └───────────┘

// IPFamily is a set of IP address families, the value of the ip-families
// option. The zero value is empty.
type IPFamily uint8

// The families of an IPFamily, each a set of that family alone.
const (
	IPFamilyIPv4 IPFamily = 1 << iota
	IPFamilyIPv6
)

// availableIPFamilyValues names the families, in the order of their bits.
var availableIPFamilyValues = []string{"ipv4", "ipv6"}

// Has reports whether s holds every family of f.
func (s IPFamily) Has(f IPFamily) bool {
	return s&f == f
}

// Strings returns the names of the families in s, ipv4 first.
func (s IPFamily) Strings() []string {
	names := []string{}
	for i, name := range availableIPFamilyValues {
		if s.Has(1 << i) {
			names = append(names, name)
		}
	}
	return names
}

// ParseIPFamily parses values, the names of the families of a non-empty
// set, each given once, in any order.
func ParseIPFamily(values []string) (IPFamily, error) {
	if len(values) == 0 {
		return 0, fmt.Errorf("must have at least one of: %s",
			strings.Join(availableIPFamilyValues, ", "))
	}
	var s IPFamily
	for _, v := range values {
		if err := checkOneOf(availableIPFamilyValues...)(v); err != nil {
			return 0, err
		}
		f := IPFamily(1) << slices.Index(availableIPFamilyValues, v)
		if s.Has(f) {
			return 0, fmt.Errorf("value '%s' is given twice", v)
		}
		s |= f
	}
	return s, nil
}

// parseIPFamilyList parses v, a TOML array of family names, with
// ParseIPFamily.
func parseIPFamilyList(v any) (IPFamily, error) {
	raw, ok := v.([]any)
	if !ok {
		return 0, fmt.Errorf("expected list, got %T", v)
	}
	values := make([]string, len(raw))
	for i, item := range raw {
		name, ok := item.(string)
		if !ok {
			return 0, fmt.Errorf("item %d: expected string, got %T", i, item)
		}
		values[i] = name
	}
	return ParseIPFamily(values)
}

// ┌────────────────┐
// │ DESYNC OPTIONS │
// └────────────────┘

// DesyncOptions are the options that desynchronize traffic from DPI: those
// of the [desync] table, or of a [[desync.rules]] entry on top of them. Each
// field is the option of the same key, such as TLSFakeStutter for
// tls-fake-stutter.
type DesyncOptions struct {
	// SafeSNI is the server name that fakes carry when they must not name
	// the real destination, such as the fake QUIC Initials. When the user
	// does not set it, serve picks one at startup and keeps the default if
	// none verifies; see Config.SetSafeSNI.
	SafeSNI string `toml:"safe-sni"`

	// The fake-ttl options set the TTL of fake packets: FakeTTLDefault
	// until the hop count to the server is learned, and the learned hop
	// count minus 1 plus FakeTTLOffset after. Either way, it is then
	// clamped to [FakeTTLMin, FakeTTLMax].
	FakeTTLDefault uint8 `toml:"fake-ttl-default"` // TTL until the hop count is known
	FakeTTLOffset  int8  `toml:"fake-ttl-offset"`  // added to a learned hop count - 1
	FakeTTLMin     uint8 `toml:"fake-ttl-min"`     // lower bound of the TTL
	FakeTTLMax     uint8 `toml:"fake-ttl-max"`     // upper bound of the TTL

	TLSSkip              bool          `toml:"tls-skip"`
	TLSSplit             TLSSplit      `toml:"tls-split"`
	TLSSplitDisorder     bool          `toml:"tls-split-disorder"`
	TLSFakePreflight     uint8         `toml:"tls-fake-preflight"`
	TLSFakePreflightData []byte        `toml:"tls-fake-preflight-data"`
	TLSFakeStutter       uint8         `toml:"tls-fake-stutter"`
	TLSFakeSeqOffset     int64         `toml:"tls-fake-seq-offset"`
	TLSFakeAckOffset     int64         `toml:"tls-fake-ack-offset"`
	TLSFakeBadMD5Sig     bool          `toml:"tls-fake-bad-md5sig"`
	TLSSynAckTimeout     time.Duration `toml:"tls-syn-ack-timeout"`

	// The quic-* options apply to the UDP flows whose first datagram is a
	// QUIC client Initial, in place of the udp-* options.
	QUICSkip          bool     `toml:"quic-skip"`
	QUICMode          QUICMode `toml:"quic-mode"`
	QUICFakePreflight uint8    `toml:"quic-fake-preflight"`

	UDPSkip              bool   `toml:"udp-skip"`
	UDPFakePreflight     uint8  `toml:"udp-fake-preflight"`
	UDPFakePreflightData []byte `toml:"udp-fake-preflight-data"`
}

// TLSUsesFakes reports whether TLS flows get fake packets: before the
// Client Hello (TLSFakePreflight) or as copies of each of its segments
// (TLSFakeStutter). TLSSkip wins over both.
func (o *DesyncOptions) TLSUsesFakes() bool {
	return !o.TLSSkip && (o.TLSFakePreflight > 0 || o.TLSFakeStutter > 0)
}

// QUICUsesFakes reports whether QUIC flows get fake packets, which need the
// raw packet sender. QUICSkip wins over QUICMode.
func (o *DesyncOptions) QUICUsesFakes() bool {
	return !o.QUICSkip && o.QUICMode == QUICModeFake && o.QUICFakePreflight > 0
}

// QUICDrops reports whether QUIC flows are dropped. QUICSkip wins over
// QUICMode: a skipped QUIC flow is relayed as it is.
func (o *DesyncOptions) QUICDrops() bool {
	return !o.QUICSkip && o.QUICMode == QUICModeDrop
}

// UDPUsesFakes reports whether UDP flows that are not QUIC get fake packets,
// which need the raw packet sender. UDPSkip wins over UDPFakePreflight.
func (o *DesyncOptions) UDPUsesFakes() bool {
	return !o.UDPSkip && o.UDPFakePreflight > 0
}

// MarshalJSON writes the options under their TOML keys. The fake preflight
// data are written as their length in bytes, as the raw bytes, dumped as
// base64, are noise in trace logs; TLSSplit and TLSSynAckTimeout are written
// in the form the user writes them.
func (o DesyncOptions) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		SafeSNI              string   `json:"safe-sni"`
		FakeTTLDefault       uint8    `json:"fake-ttl-default"`
		FakeTTLOffset        int8     `json:"fake-ttl-offset"`
		FakeTTLMin           uint8    `json:"fake-ttl-min"`
		FakeTTLMax           uint8    `json:"fake-ttl-max"`
		TLSSkip              bool     `json:"tls-skip"`
		TLSSplit             string   `json:"tls-split"`
		TLSSplitDisorder     bool     `json:"tls-split-disorder"`
		TLSFakePreflight     uint8    `json:"tls-fake-preflight"`
		TLSFakePreflightData int      `json:"tls-fake-preflight-data"`
		TLSFakeStutter       uint8    `json:"tls-fake-stutter"`
		TLSFakeSeqOffset     int64    `json:"tls-fake-seq-offset"`
		TLSFakeAckOffset     int64    `json:"tls-fake-ack-offset"`
		TLSFakeBadMD5Sig     bool     `json:"tls-fake-bad-md5sig"`
		TLSSynAckTimeout     string   `json:"tls-syn-ack-timeout"`
		QUICSkip             bool     `json:"quic-skip"`
		QUICMode             QUICMode `json:"quic-mode"`
		QUICFakePreflight    uint8    `json:"quic-fake-preflight"`
		UDPSkip              bool     `json:"udp-skip"`
		UDPFakePreflight     uint8    `json:"udp-fake-preflight"`
		UDPFakePreflightData int      `json:"udp-fake-preflight-data"`
	}{
		SafeSNI:              o.SafeSNI,
		FakeTTLDefault:       o.FakeTTLDefault,
		FakeTTLOffset:        o.FakeTTLOffset,
		FakeTTLMin:           o.FakeTTLMin,
		FakeTTLMax:           o.FakeTTLMax,
		TLSSkip:              o.TLSSkip,
		TLSSplit:             o.TLSSplit.String(),
		TLSSplitDisorder:     o.TLSSplitDisorder,
		TLSFakePreflight:     o.TLSFakePreflight,
		TLSFakePreflightData: len(o.TLSFakePreflightData),
		TLSFakeStutter:       o.TLSFakeStutter,
		TLSFakeSeqOffset:     o.TLSFakeSeqOffset,
		TLSFakeAckOffset:     o.TLSFakeAckOffset,
		TLSFakeBadMD5Sig:     o.TLSFakeBadMD5Sig,
		TLSSynAckTimeout:     o.TLSSynAckTimeout.String(),
		QUICSkip:             o.QUICSkip,
		QUICMode:             o.QUICMode,
		QUICFakePreflight:    o.QUICFakePreflight,
		UDPSkip:              o.UDPSkip,
		UDPFakePreflight:     o.UDPFakePreflight,
		UDPFakePreflightData: len(o.UDPFakePreflightData),
	})
}

// DesyncPatch holds the desync options that one layer sets: the [desync]
// table, the flags or a [[desync.rules]] entry. A nil field is unset. Each
// field mirrors the DesyncOptions field of the same name and tag.
type DesyncPatch struct {
	SafeSNI *string `toml:"safe-sni"`

	FakeTTLDefault *uint8 `toml:"fake-ttl-default"`
	FakeTTLOffset  *int8  `toml:"fake-ttl-offset"`
	FakeTTLMin     *uint8 `toml:"fake-ttl-min"`
	FakeTTLMax     *uint8 `toml:"fake-ttl-max"`

	TLSSkip              *bool          `toml:"tls-skip"`
	TLSSplit             *TLSSplit      `toml:"tls-split"`
	TLSSplitDisorder     *bool          `toml:"tls-split-disorder"`
	TLSFakePreflight     *uint8         `toml:"tls-fake-preflight"`
	TLSFakePreflightData *[]byte        `toml:"tls-fake-preflight-data"`
	TLSFakeStutter       *uint8         `toml:"tls-fake-stutter"`
	TLSFakeSeqOffset     *int64         `toml:"tls-fake-seq-offset"`
	TLSFakeAckOffset     *int64         `toml:"tls-fake-ack-offset"`
	TLSFakeBadMD5Sig     *bool          `toml:"tls-fake-bad-md5sig"`
	TLSSynAckTimeout     *time.Duration `toml:"tls-syn-ack-timeout"`

	QUICSkip          *bool     `toml:"quic-skip"`
	QUICMode          *QUICMode `toml:"quic-mode"`
	QUICFakePreflight *uint8    `toml:"quic-fake-preflight"`

	UDPSkip              *bool   `toml:"udp-skip"`
	UDPFakePreflight     *uint8  `toml:"udp-fake-preflight"`
	UDPFakePreflightData *[]byte `toml:"udp-fake-preflight-data"`
}

// ApplyTo sets each option of o that p sets.
func (p *DesyncPatch) ApplyTo(o *DesyncOptions) {
	if p.SafeSNI != nil {
		o.SafeSNI = *p.SafeSNI
	}
	if p.FakeTTLDefault != nil {
		o.FakeTTLDefault = *p.FakeTTLDefault
	}
	if p.FakeTTLOffset != nil {
		o.FakeTTLOffset = *p.FakeTTLOffset
	}
	if p.FakeTTLMin != nil {
		o.FakeTTLMin = *p.FakeTTLMin
	}
	if p.FakeTTLMax != nil {
		o.FakeTTLMax = *p.FakeTTLMax
	}
	if p.TLSSkip != nil {
		o.TLSSkip = *p.TLSSkip
	}
	if p.TLSSplit != nil {
		o.TLSSplit = *p.TLSSplit
	}
	if p.TLSSplitDisorder != nil {
		o.TLSSplitDisorder = *p.TLSSplitDisorder
	}
	if p.TLSFakePreflight != nil {
		o.TLSFakePreflight = *p.TLSFakePreflight
	}
	if p.TLSFakePreflightData != nil {
		o.TLSFakePreflightData = *p.TLSFakePreflightData
	}
	if p.TLSFakeStutter != nil {
		o.TLSFakeStutter = *p.TLSFakeStutter
	}
	if p.TLSFakeSeqOffset != nil {
		o.TLSFakeSeqOffset = *p.TLSFakeSeqOffset
	}
	if p.TLSFakeAckOffset != nil {
		o.TLSFakeAckOffset = *p.TLSFakeAckOffset
	}
	if p.TLSFakeBadMD5Sig != nil {
		o.TLSFakeBadMD5Sig = *p.TLSFakeBadMD5Sig
	}
	if p.TLSSynAckTimeout != nil {
		o.TLSSynAckTimeout = *p.TLSSynAckTimeout
	}
	if p.QUICSkip != nil {
		o.QUICSkip = *p.QUICSkip
	}
	if p.QUICMode != nil {
		o.QUICMode = *p.QUICMode
	}
	if p.QUICFakePreflight != nil {
		o.QUICFakePreflight = *p.QUICFakePreflight
	}
	if p.UDPSkip != nil {
		o.UDPSkip = *p.UDPSkip
	}
	if p.UDPFakePreflight != nil {
		o.UDPFakePreflight = *p.UDPFakePreflight
	}
	if p.UDPFakePreflightData != nil {
		o.UDPFakePreflightData = *p.UDPFakePreflightData
	}
}

// setKeys returns the key of each option that p sets.
func (p *DesyncPatch) setKeys() []string {
	var keys []string
	set := func(isSet bool, key string) {
		if isSet {
			keys = append(keys, key)
		}
	}
	set(p.SafeSNI != nil, "safe-sni")
	set(p.FakeTTLDefault != nil, "fake-ttl-default")
	set(p.FakeTTLOffset != nil, "fake-ttl-offset")
	set(p.FakeTTLMin != nil, "fake-ttl-min")
	set(p.FakeTTLMax != nil, "fake-ttl-max")
	set(p.TLSSkip != nil, "tls-skip")
	set(p.TLSSplit != nil, "tls-split")
	set(p.TLSSplitDisorder != nil, "tls-split-disorder")
	set(p.TLSFakePreflight != nil, "tls-fake-preflight")
	set(p.TLSFakePreflightData != nil, "tls-fake-preflight-data")
	set(p.TLSFakeStutter != nil, "tls-fake-stutter")
	set(p.TLSFakeSeqOffset != nil, "tls-fake-seq-offset")
	set(p.TLSFakeAckOffset != nil, "tls-fake-ack-offset")
	set(p.TLSFakeBadMD5Sig != nil, "tls-fake-bad-md5sig")
	set(p.TLSSynAckTimeout != nil, "tls-syn-ack-timeout")
	set(p.QUICSkip != nil, "quic-skip")
	set(p.QUICMode != nil, "quic-mode")
	set(p.QUICFakePreflight != nil, "quic-fake-preflight")
	set(p.UDPSkip != nil, "udp-skip")
	set(p.UDPFakePreflight != nil, "udp-fake-preflight")
	set(p.UDPFakePreflightData != nil, "udp-fake-preflight-data")
	return keys
}

// setsTLS reports whether p sets a tls-* option.
func (p *DesyncPatch) setsTLS() bool {
	return p.TLSSkip != nil || p.TLSSplit != nil || p.TLSSplitDisorder != nil ||
		p.TLSFakePreflight != nil || p.TLSFakePreflightData != nil ||
		p.TLSFakeStutter != nil || p.TLSFakeSeqOffset != nil ||
		p.TLSFakeAckOffset != nil || p.TLSFakeBadMD5Sig != nil ||
		p.TLSSynAckTimeout != nil
}

// setsQUIC reports whether p sets a quic-* option.
func (p *DesyncPatch) setsQUIC() bool {
	return p.QUICSkip != nil || p.QUICMode != nil || p.QUICFakePreflight != nil
}

// setsUDP reports whether p sets a udp-* option.
func (p *DesyncPatch) setsUDP() bool {
	return p.UDPSkip != nil || p.UDPFakePreflight != nil ||
		p.UDPFakePreflightData != nil
}

// UnmarshalTOML sets the options of the keys that the [desync] table data
// has, which holds the keys of every kind of flow side by side: safe-sni,
// fake-ttl-*, tls-*, udp-* and quic-*.
func (p *DesyncPatch) UnmarshalTOML(data any) (err error) {
	m, ok := data.(map[string]any)
	if !ok {
		return fmt.Errorf("'desync' must be table type")
	}

	if err = p.unmarshalFakeTTL(m); err != nil {
		return err
	}
	if err = p.unmarshalTLS(m); err != nil {
		return err
	}
	if err = p.unmarshalUDP(m); err != nil {
		return err
	}
	if err = p.unmarshalQUIC(m); err != nil {
		return err
	}
	return p.unmarshalSafeSNI(m)
}

// unmarshalSafeSNI sets safe-sni from a [desync] table or a [[desync.rules]]
// entry, and ignores its other keys.
func (p *DesyncPatch) unmarshalSafeSNI(m map[string]any) (err error) {
	p.SafeSNI = findFrom(m, "safe-sni", parseStringFn(CheckHostname), &err)
	return err
}

// unmarshalFakeTTL sets the fake-ttl-* options from a [desync] table or a
// [[desync.rules]] entry, and ignores its other keys.
func (p *DesyncPatch) unmarshalFakeTTL(m map[string]any) (err error) {
	p.FakeTTLDefault = findFrom(
		m, "fake-ttl-default", parseIntFn[uint8](checkUint8NonZero), &err,
	)
	p.FakeTTLMin = findFrom(
		m, "fake-ttl-min", parseIntFn[uint8](checkUint8NonZero), &err,
	)
	p.FakeTTLMax = findFrom(
		m, "fake-ttl-max", parseIntFn[uint8](checkUint8NonZero), &err,
	)
	p.FakeTTLOffset = findFrom(m, "fake-ttl-offset", parseIntFn[int8](checkInt8), &err)

	return err
}

// unmarshalTLS sets the tls-* options from a [desync] table or a
// [[desync.rules]] entry, and ignores its other keys.
func (p *DesyncPatch) unmarshalTLS(m map[string]any) (err error) {
	parseSplit := func(v any) (TLSSplit, error) {
		s, err := parseStringFn(nil)(v)
		if err != nil {
			return TLSSplit{}, err
		}
		return ParseTLSSplit(s)
	}
	p.TLSSplit = findFrom(m, "tls-split", parseSplit, &err)
	p.TLSSplitDisorder = findFrom(m, "tls-split-disorder", parseBoolFn(), &err)
	p.TLSFakePreflight = findFrom(
		m, "tls-fake-preflight", parseIntFn[uint8](checkUint8), &err,
	)
	p.TLSFakeStutter = findFrom(
		m, "tls-fake-stutter", parseIntFn[uint8](checkUint8), &err,
	)
	// findSliceFrom returns nil only for an absent key. An empty list sets
	// empty data, which asks for the default fakes even over the data of a
	// lower layer.
	if data := findSliceFrom(
		m, "tls-fake-preflight-data", parseByteFn(nil), &err,
	); data != nil {
		p.TLSFakePreflightData = &data
	}
	p.TLSFakeSeqOffset = findFrom(
		m, "tls-fake-seq-offset", parseIntFn[int64](checkSeqOffset), &err,
	)
	p.TLSFakeAckOffset = findFrom(
		m, "tls-fake-ack-offset", parseIntFn[int64](checkSeqOffset), &err,
	)
	p.TLSFakeBadMD5Sig = findFrom(m, "tls-fake-bad-md5sig", parseBoolFn(), &err)
	p.TLSSynAckTimeout = mapPtr(
		findFrom(m, "tls-syn-ack-timeout", parseIntFn[uint16](checkUint16), &err),
		millis[uint16],
	)
	p.TLSSkip = findFrom(m, "tls-skip", parseBoolFn(), &err)

	return err
}

// unmarshalUDP sets the udp-* options from a [desync] table or a
// [[desync.rules]] entry, and ignores its other keys.
func (p *DesyncPatch) unmarshalUDP(m map[string]any) (err error) {
	p.UDPSkip = findFrom(m, "udp-skip", parseBoolFn(), &err)
	p.UDPFakePreflight = findFrom(
		m, "udp-fake-preflight", parseIntFn[uint8](checkUint8), &err,
	)
	// findSliceFrom returns nil only for an absent key, so an empty list sets
	// empty data, even over the data of a lower layer.
	if data := findSliceFrom(
		m, "udp-fake-preflight-data", parseByteFn(nil), &err,
	); data != nil {
		p.UDPFakePreflightData = &data
	}

	return err
}

// unmarshalQUIC sets the quic-* options from a [desync] table or a
// [[desync.rules]] entry, and ignores its other keys.
func (p *DesyncPatch) unmarshalQUIC(m map[string]any) (err error) {
	p.QUICSkip = findFrom(m, "quic-skip", parseBoolFn(), &err)
	p.QUICMode = mapPtr(
		findFrom(
			m, "quic-mode", parseStringFn(checkOneOf(availableQUICModeValues...)), &err,
		),
		mustParseQUICMode,
	)
	p.QUICFakePreflight = findFrom(
		m, "quic-fake-preflight", parseIntFn[uint8](checkUint8), &err,
	)

	return err
}

// ┌─────────────┐
// │ DNS OPTIONS │
// └─────────────┘

type DNSModeType int

var availableDNSModeValues = []string{"udp", "https", "system"}

const (
	DNSModeUDP DNSModeType = iota
	DNSModeHTTPS
	DNSModeSystem
)

func (t DNSModeType) String() string {
	return availableDNSModeValues[t]
}

func (t DNSModeType) MarshalText() ([]byte, error) {
	return []byte(t.String()), nil
}

type DNSOptions struct {
	Mode     DNSModeType `toml:"mode"`
	Addr     net.TCPAddr `toml:"addr"`
	HTTPSURL string      `toml:"https-url"`
	// Timeout bounds each DNS lookup; it must be at least 1ms.
	Timeout time.Duration `toml:"timeout"`
}

// MarshalJSON renders Addr as "host:port" (net.TCPAddr's default
// JSON dumps each field separately), Timeout via String() (e.g. "5s")
// and lets the enum use its MarshalText for string output.
func (o DNSOptions) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Mode     DNSModeType `json:"mode"`
		Addr     string      `json:"addr"`
		HTTPSURL string      `json:"https-url"`
		Timeout  string      `json:"timeout"`
	}{
		Mode:     o.Mode,
		Addr:     o.Addr.String(),
		HTTPSURL: o.HTTPSURL,
		Timeout:  o.Timeout.String(),
	})
}

// DNSPatch holds the DNS options that one layer sets: the [dns] table, the
// flags or a [[dns.rules]] entry. A nil field is unset. Each field mirrors the
// DNSOptions field of the same name and tag.
type DNSPatch struct {
	Mode     *DNSModeType   `toml:"mode"`
	Addr     *net.TCPAddr   `toml:"addr"`
	HTTPSURL *string        `toml:"https-url"`
	Timeout  *time.Duration `toml:"timeout"`
}

// ApplyTo sets each option of o that p sets.
func (p *DNSPatch) ApplyTo(o *DNSOptions) {
	if p.Mode != nil {
		o.Mode = *p.Mode
	}
	if p.Addr != nil {
		o.Addr = *p.Addr
	}
	if p.HTTPSURL != nil {
		o.HTTPSURL = *p.HTTPSURL
	}
	if p.Timeout != nil {
		o.Timeout = *p.Timeout
	}
}

// setKeys returns the key of each option that p sets.
func (p *DNSPatch) setKeys() []string {
	var keys []string
	set := func(isSet bool, key string) {
		if isSet {
			keys = append(keys, key)
		}
	}
	set(p.Mode != nil, "mode")
	set(p.Addr != nil, "addr")
	set(p.HTTPSURL != nil, "https-url")
	set(p.Timeout != nil, "timeout")
	return keys
}

// UnmarshalTOML sets the options of the keys that the [dns] table data has.
func (p *DNSPatch) UnmarshalTOML(data any) (err error) {
	m, ok := data.(map[string]any)
	if !ok {
		return fmt.Errorf("'dns' must be table type")
	}

	p.Mode = mapPtr(
		findFrom(m, "mode", parseStringFn(checkDNSMode), &err),
		MustParseDNSModeType,
	)
	p.Addr = mapPtr(
		findFrom(m, "addr", parseStringFn(checkHostPort), &err),
		MustParseTCPAddr,
	)
	p.HTTPSURL = findFrom(m, "https-url", parseStringFn(checkHTTPSEndpoint), &err)
	p.Timeout = mapPtr(
		findFrom(m, "timeout", parseIntFn[uint16](checkDNSTimeout), &err),
		millis[uint16],
	)

	return err
}

// ┌───────────────┐
// │ RUNTIME PATCH │
// └───────────────┘

// RuntimePatch holds the options of the runtime sections that one layer sets:
// the config file or the flags.
type RuntimePatch struct {
	Conn   ConnPatch
	DNS    DNSPatch
	Desync DesyncPatch
}

// ApplyTo sets each option of c that p sets.
func (p *RuntimePatch) ApplyTo(c *RuntimeConfig) {
	p.Conn.ApplyTo(&c.Conn)
	p.DNS.ApplyTo(&c.DNS)
	p.Desync.ApplyTo(&c.Desync)
}

// UnmarshalTOML sets the options of the [conn], [dns] and [desync] tables of
// the top-level table data, and ignores its other keys.
func (p *RuntimePatch) UnmarshalTOML(data any) (err error) {
	m, ok := data.(map[string]any)
	if !ok {
		return fmt.Errorf("non-table type config file")
	}

	if v, ok := m["conn"]; ok && err == nil {
		err = p.Conn.UnmarshalTOML(v)
	}
	if v, ok := m["dns"]; ok && err == nil {
		err = p.DNS.UnmarshalTOML(v)
	}
	if v, ok := m["desync"]; ok && err == nil {
		err = p.Desync.UnmarshalTOML(v)
	}

	return err
}

// ┌───────────┐
// │ TLS SPLIT │
// └───────────┘

// TLSSplitMode is how the Client Hello is cut into pieces.
type TLSSplitMode int

var availableTLSSplitModeValues = []string{"sni", "random", "chunk", "custom", "none"}

const (
	TLSSplitSNI TLSSplitMode = iota
	TLSSplitRandom
	TLSSplitChunk
	TLSSplitCustom
	TLSSplitNone
)

func (m TLSSplitMode) String() string {
	return availableTLSSplitModeValues[m]
}

// TLSSplit is a parsed split value, such as "mode=chunk:size=35..40". Its
// slices are built once by ParseTLSSplit and shared read-only by every
// connection and rule that uses it.
type TLSSplit struct {
	Mode TLSSplitMode
	// ChunkSizes are the sizes of chunk mode: every size of the range,
	// ascending, at least one.
	ChunkSizes []int
	// Positions are the cuts of custom mode, in the order written.
	Positions []SegmentPlan
}

// String returns s in the form ParseTLSSplit reads back.
func (s TLSSplit) String() string {
	out := "mode=" + s.Mode.String()
	switch s.Mode {
	case TLSSplitChunk:
		if len(s.ChunkSizes) > 0 {
			first, last := s.ChunkSizes[0], s.ChunkSizes[len(s.ChunkSizes)-1]
			out += ":size=" + formatRange(first, last)
		}
	case TLSSplitCustom:
		items := make([]string, len(s.Positions))
		for i, p := range s.Positions {
			items[i] = p.String()
		}
		out += ":pos=" + strings.Join(items, ",")
	}
	return out
}

// SegmentAnchor is the point of the Client Hello a cut position counts from.
type SegmentAnchor int

var availableSegmentAnchorValues = []string{"", "sni", "midsni", "endsni", "end"}

const (
	// SegmentAnchorStart is the first byte of the record, header included.
	SegmentAnchorStart SegmentAnchor = iota
	// SegmentAnchorSNI is the first byte of the server name.
	SegmentAnchorSNI
	// SegmentAnchorMidSNI is the middle of the server name, rounded down.
	SegmentAnchorMidSNI
	// SegmentAnchorEndSNI is the byte after the last byte of the server name.
	SegmentAnchorEndSNI
	// SegmentAnchorEnd is the byte after the last byte of the record.
	SegmentAnchorEnd
)

func (a SegmentAnchor) String() string {
	return availableSegmentAnchorValues[a]
}

// SegmentPlan is one cut position of custom mode: an offset from Anchor,
// drawn from Min..Max for each Client Hello. A single offset has
// Min == Max.
type SegmentPlan struct {
	Anchor   SegmentAnchor
	Min, Max int
}

// String returns p as ParseTLSSplit reads it in a pos list.
func (p SegmentPlan) String() string {
	switch {
	case p.Anchor == SegmentAnchorStart:
		return formatRange(p.Min, p.Max)
	case p.Min == 0 && p.Max == 0:
		return p.Anchor.String()
	case p.Min >= 0:
		return p.Anchor.String() + "+" + formatRange(p.Min, p.Max)
	default:
		// The sign applies to the whole range: {-3, -1} is "-1..3".
		return p.Anchor.String() + "-" + formatRange(-p.Max, -p.Min)
	}
}

// formatRange returns "lo" when lo == hi, or else "lo..hi".
func formatRange(lo, hi int) string {
	if lo == hi {
		return strconv.Itoa(lo)
	}
	return strconv.Itoa(lo) + ".." + strconv.Itoa(hi)
}

// ┌───────────┐
// │ QUIC MODE │
// └───────────┘

// QUICMode is what spoofdpi does with a QUIC flow.
type QUICMode uint8

var availableQUICModeValues = []string{"fake", "drop"}

const (
	// QUICModeFake sends fake packets before the flow's first datagram.
	QUICModeFake QUICMode = iota
	// QUICModeDrop drops the flow, so that browsers fall back to TCP.
	QUICModeDrop
)

func (m QUICMode) String() string {
	return availableQUICModeValues[m]
}

func (m QUICMode) MarshalText() ([]byte, error) {
	return []byte(m.String()), nil
}

func mustParseQUICMode(s string) QUICMode {
	switch s {
	case "fake":
		return QUICModeFake
	case "drop":
		return QUICModeDrop
	default:
		panic(fmt.Sprintf("cannot parse %q to QUICMode", s))
	}
}

// ┌──────────────┐
// │ ADDR MATCH   │
// └──────────────┘

// ┌──────────────┐
// │ MATCH ATTRS  │
// └──────────────┘

type MatchAttrs struct {
	Domains []string `toml:"domains"`
	CIDRs   []string `toml:"cidrs"`
}

func (a MatchAttrs) MarshalJSON() ([]byte, error) {
	out := struct {
		Domains string `json:"domains,omitempty"`
		CIDRs   string `json:"cidrs,omitempty"`
	}{}
	if n := len(a.Domains); n > 0 {
		out.Domains = fmt.Sprintf("%d items", n)
	}
	if n := len(a.CIDRs); n > 0 {
		out.CIDRs = fmt.Sprintf("%d items", n)
	}
	return json.Marshal(out)
}

func (a *MatchAttrs) UnmarshalTOML(data any) (err error) {
	v, ok := data.(map[string]any)
	if !ok {
		return fmt.Errorf("'match' must be table type")
	}

	if raw := findSliceFrom(v, "domains", parseStringFn(nil), &err); raw != nil {
		for _, d := range raw {
			if e := checkDomainPattern(d); e != nil {
				return fmt.Errorf("invalid domain %q: %w", d, e)
			}
		}
		a.Domains = raw
	}

	if raw := findSliceFrom(v, "cidrs", parseStringFn(nil), &err); raw != nil {
		for _, c := range raw {
			if e := checkCIDR(c); e != nil {
				return fmt.Errorf("invalid cidr %q: %w", c, e)
			}
		}
		a.CIDRs = raw
	}

	if err == nil {
		err = checkMatchAttrs(*a)
	}

	return err
}

// ┌──────┐
// │ RULE │
// └──────┘

// MustParseLogLevel keeps the legacy string-to-zerolog conversion exported
// for callers that previously normalised log levels via this helper.
var _ = strings.ToLower
