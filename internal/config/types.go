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
)

var availableAppModeValues = []string{"http", "socks5", "tun"}

func (t AppModeType) String() string {
	return availableAppModeValues[t]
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
	// IPFamily holds the families of the addresses that a connection may
	// use.
	IPFamily IPFamily `toml:"ip-family"`
}

// MarshalJSON renders durations via String() (e.g. "10s") instead of
// raw nanoseconds so trace logs are readable.
func (o ConnOptions) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		TCPTimeout     string   `json:"tcp-timeout"`
		UDPIdleTimeout string   `json:"udp-idle-timeout"`
		IPFamily       []string `json:"ip-family"`
	}{
		TCPTimeout:     o.TCPTimeout.String(),
		UDPIdleTimeout: o.UDPIdleTimeout.String(),
		IPFamily:       o.IPFamily.Strings(),
	})
}

func (o *ConnOptions) UnmarshalTOML(data any) (err error) {
	v, ok := data.(map[string]any)
	if !ok {
		return fmt.Errorf("non-table type connection config")
	}

	if p := findFrom(
		v,
		"tcp-timeout",
		parseIntFn[uint32](checkConnTimeout),
		&err,
	); isOk(
		p,
		err,
	) {
		o.TCPTimeout = time.Duration(*p) * time.Millisecond
	}
	if p := findFrom(
		v,
		"udp-idle-timeout",
		parseIntFn[uint32](checkConnTimeout),
		&err,
	); isOk(
		p,
		err,
	) {
		o.UDPIdleTimeout = time.Duration(*p) * time.Millisecond
	}
	if p := findFrom(v, "ip-family", parseIPFamilyList, &err); isOk(p, err) {
		o.IPFamily = *p
	}

	return err
}

// ┌───────────┐
// │ IP FAMILY │
// └───────────┘

// IPFamily is a set of IP address families, the value of the ip-family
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
	SafeSNI string

	// The fake-ttl options set the TTL of fake packets: FakeTTLDefault
	// until the hop count to the server is learned, and the learned hop
	// count minus 1 plus FakeTTLOffset after. Either way, it is then
	// clamped to [FakeTTLMin, FakeTTLMax].
	FakeTTLDefault uint8 // TTL while the hop count is unknown
	FakeTTLOffset  int8  // added to a learned hop count minus 1
	FakeTTLMin     uint8 // lower bound of the TTL
	FakeTTLMax     uint8 // upper bound of the TTL

	TLSSkip              bool
	TLSSplit             TLSSplit
	TLSSplitDisorder     bool
	TLSFakePreflight     uint8
	TLSFakePreflightData []byte
	TLSFakeStutter       uint8
	TLSFakeSeqOffset     int64
	TLSFakeAckOffset     int64
	TLSFakeBadMD5Sig     bool
	TLSSynAckTimeout     time.Duration

	// The quic-* options apply to the UDP flows whose first datagram is a
	// QUIC client Initial, in place of the udp-* options.
	QUICSkip          bool
	QUICMode          QUICMode
	QUICFakePreflight uint8

	UDPSkip              bool
	UDPFakePreflight     uint8
	UDPFakePreflightData []byte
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

// UnmarshalTOML reads the options of the [desync] table, which holds the
// keys of every kind of flow side by side: safe-sni, fake-ttl-*, tls-*,
// udp-* and quic-*.
func (o *DesyncOptions) UnmarshalTOML(data any) (err error) {
	m, ok := data.(map[string]any)
	if !ok {
		return fmt.Errorf("'desync' must be table type")
	}

	if err = o.unmarshalFakeTTL(m); err != nil {
		return err
	}
	if err = o.unmarshalTLS(m); err != nil {
		return err
	}
	if err = o.unmarshalUDP(m); err != nil {
		return err
	}
	if err = o.unmarshalQUIC(m); err != nil {
		return err
	}
	return o.unmarshalSafeSNI(m)
}

// unmarshalSafeSNI reads the safe-sni key of a [desync] table or a
// [[desync.rules]] entry, and ignores its other keys.
func (o *DesyncOptions) unmarshalSafeSNI(m map[string]any) (err error) {
	if p := findFrom(m, "safe-sni", parseStringFn(CheckHostname), &err); isOk(p, err) {
		o.SafeSNI = *p
	}
	return err
}

// unmarshalFakeTTL reads the fake-ttl-* keys of a [desync] table or a
// [[desync.rules]] entry, and ignores its other keys.
func (o *DesyncOptions) unmarshalFakeTTL(m map[string]any) (err error) {
	if p := findFrom(
		m,
		"fake-ttl-default",
		parseIntFn[uint8](checkUint8NonZero),
		&err,
	); isOk(
		p,
		err,
	) {
		o.FakeTTLDefault = *p
	}
	if p := findFrom(
		m,
		"fake-ttl-min",
		parseIntFn[uint8](checkUint8NonZero),
		&err,
	); isOk(
		p,
		err,
	) {
		o.FakeTTLMin = *p
	}
	if p := findFrom(
		m,
		"fake-ttl-max",
		parseIntFn[uint8](checkUint8NonZero),
		&err,
	); isOk(p, err) {
		o.FakeTTLMax = *p
	}
	if p := findFrom(
		m,
		"fake-ttl-offset",
		parseIntFn[int8](checkInt8),
		&err,
	); isOk(
		p,
		err,
	) {
		o.FakeTTLOffset = *p
	}

	return err
}

// unmarshalTLS reads the tls-* keys of a [desync] table or a
// [[desync.rules]] entry, and ignores its other keys.
func (o *DesyncOptions) unmarshalTLS(m map[string]any) (err error) {
	parseSplit := func(v any) (TLSSplit, error) {
		s, err := parseStringFn(nil)(v)
		if err != nil {
			return TLSSplit{}, err
		}
		return ParseTLSSplit(s)
	}
	if p := findFrom(m, "tls-split", parseSplit, &err); isOk(p, err) {
		o.TLSSplit = *p
	}
	if p := findFrom(m, "tls-split-disorder", parseBoolFn(), &err); isOk(p, err) {
		o.TLSSplitDisorder = *p
	}
	if p := findFrom(
		m,
		"tls-fake-preflight",
		parseIntFn[uint8](checkUint8),
		&err,
	); isOk(p, err) {
		o.TLSFakePreflight = *p
	}

	if p := findFrom(
		m,
		"tls-fake-stutter",
		parseIntFn[uint8](checkUint8),
		&err,
	); isOk(
		p,
		err,
	) {
		o.TLSFakeStutter = *p
	}

	if data := findSliceFrom(
		m,
		"tls-fake-preflight-data",
		parseByteFn(nil),
		&err,
	); data != nil {
		o.TLSFakePreflightData = data
	}

	if p := findFrom(
		m,
		"tls-fake-seq-offset",
		parseIntFn[int64](checkSeqOffset),
		&err,
	); isOk(
		p,
		err,
	) {
		o.TLSFakeSeqOffset = *p
	}
	if p := findFrom(
		m,
		"tls-fake-ack-offset",
		parseIntFn[int64](checkSeqOffset),
		&err,
	); isOk(
		p,
		err,
	) {
		o.TLSFakeAckOffset = *p
	}
	if p := findFrom(m, "tls-fake-bad-md5sig", parseBoolFn(), &err); isOk(p, err) {
		o.TLSFakeBadMD5Sig = *p
	}
	if p := findFrom(
		m,
		"tls-syn-ack-timeout",
		parseIntFn[uint16](checkUint16),
		&err,
	); isOk(p, err) {
		o.TLSSynAckTimeout = time.Duration(*p) * time.Millisecond
	}

	if p := findFrom(m, "tls-skip", parseBoolFn(), &err); isOk(p, err) {
		o.TLSSkip = *p
	}

	return err
}

// unmarshalUDP reads the udp-* keys of a [desync] table or a
// [[desync.rules]] entry, and ignores its other keys.
func (o *DesyncOptions) unmarshalUDP(m map[string]any) (err error) {
	if p := findFrom(m, "udp-skip", parseBoolFn(), &err); isOk(p, err) {
		o.UDPSkip = *p
	}
	if p := findFrom(
		m,
		"udp-fake-preflight",
		parseIntFn[uint8](checkUint8),
		&err,
	); isOk(p, err) {
		o.UDPFakePreflight = *p
	}
	if data := findSliceFrom(
		m,
		"udp-fake-preflight-data",
		parseByteFn(nil),
		&err,
	); data != nil {
		o.UDPFakePreflightData = data
	}

	return err
}

// unmarshalQUIC reads the quic-* keys of a [desync] table or a
// [[desync.rules]] entry, and ignores its other keys.
func (o *DesyncOptions) unmarshalQUIC(m map[string]any) (err error) {
	if p := findFrom(m, "quic-skip", parseBoolFn(), &err); isOk(p, err) {
		o.QUICSkip = *p
	}
	if p := findFrom(
		m,
		"quic-mode",
		parseStringFn(checkOneOf(availableQUICModeValues...)),
		&err,
	); isOk(p, err) {
		o.QUICMode = mustParseQUICMode(*p)
	}
	if p := findFrom(
		m,
		"quic-fake-preflight",
		parseIntFn[uint8](checkUint8),
		&err,
	); isOk(p, err) {
		o.QUICFakePreflight = *p
	}

	return err
}

// ┌─────────────┐
// │ DNS OPTIONS │
// └─────────────┘

type (
	DNSModeType  int
	DNSQueryType int
)

var (
	availableDNSModeValues = []string{"udp", "https", "system"}
	// availableDNSQueryValues names the DNSQueryType values in logs. They are
	// not option values: the query type follows the ip-family option (see
	// DNSQueryTypeOf).
	availableDNSQueryValues = []string{"ipv4", "ipv6", "all"}
)

const (
	DNSModeUDP DNSModeType = iota
	DNSModeHTTPS
	DNSModeSystem
)

const (
	DNSQueryIPv4 DNSQueryType = iota
	DNSQueryIPv6
	DNSQueryAll
)

func (t DNSModeType) String() string {
	return availableDNSModeValues[t]
}

func (t DNSModeType) MarshalText() ([]byte, error) {
	return []byte(t.String()), nil
}

func (t DNSQueryType) String() string {
	return availableDNSQueryValues[t]
}

func (t DNSQueryType) MarshalText() ([]byte, error) {
	return []byte(t.String()), nil
}

type DNSOptions struct {
	Mode     DNSModeType `toml:"mode"`
	Addr     net.TCPAddr `toml:"addr"`
	HTTPSURL string      `toml:"https-url"`
	// QType is the record types to query. It is not an option: it is
	// derived from the ip-family option of the connection settings (see
	// DNSQueryTypeOf), and it is part of the DNS cache key.
	QType DNSQueryType `toml:"-"`
	// Timeout bounds each DNS lookup; it must be at least 1ms.
	Timeout time.Duration `toml:"timeout"`
}

// DNSQueryTypeOf returns the record types to query for a connection whose
// ip-family option is families: A for ipv4, AAAA for ipv6, both for both.
// An empty set, which only Config.DisableIPv6 leaves, queries A; its
// connections use no address anyway.
func DNSQueryTypeOf(families IPFamily) DNSQueryType {
	switch {
	case families.Has(IPFamilyIPv4 | IPFamilyIPv6):
		return DNSQueryAll
	case families.Has(IPFamilyIPv6):
		return DNSQueryIPv6
	default:
		return DNSQueryIPv4
	}
}

// MarshalJSON renders Addr as "host:port" (net.TCPAddr's default
// JSON dumps each field separately), Timeout via String() (e.g. "5s")
// and lets the enums use their MarshalText for string output. QType is
// left out: it follows the ip-family option, which ConnOptions shows.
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

func (o *DNSOptions) UnmarshalTOML(data any) (err error) {
	m, ok := data.(map[string]any)
	if !ok {
		return fmt.Errorf("'dns' must be table type")
	}

	if p := findFrom(m, "mode", parseStringFn(checkDNSMode), &err); isOk(p, err) {
		o.Mode = MustParseDNSModeType(*p)
	}
	if p := findFrom(m, "addr", parseStringFn(checkHostPort), &err); isOk(p, err) {
		o.Addr = MustParseTCPAddr(*p)
	}
	if p := findFrom(
		m,
		"https-url",
		parseStringFn(checkHTTPSEndpoint),
		&err,
	); isOk(
		p,
		err,
	) {
		o.HTTPSURL = *p
	}
	if p := findFrom(
		m,
		"timeout",
		parseIntFn[uint16](checkDNSTimeout),
		&err,
	); isOk(
		p,
		err,
	) {
		o.Timeout = time.Duration(*p) * time.Millisecond
	}

	return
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
