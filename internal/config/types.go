package config

import (
	"encoding/json"
	"fmt"
	"net"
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
	// IPv6 is the global ipv6 option. Rules inherit it unless they set
	// their own; RuntimeConfig.IPv6 holds the value a connection uses.
	IPv6 bool `toml:"ipv6"`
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
	if p := findFrom(m, "ipv6", parseBoolFn(), &err); isOk(p, err) {
		o.IPv6 = *p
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
}

// MarshalJSON renders durations via String() (e.g. "10s") instead of
// raw nanoseconds so trace logs are readable.
func (o ConnOptions) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		TCPTimeout     string `json:"tcp-timeout"`
		UDPIdleTimeout string `json:"udp-idle-timeout"`
	}{
		TCPTimeout:     o.TCPTimeout.String(),
		UDPIdleTimeout: o.UDPIdleTimeout.String(),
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

	return err
}

// ┌────────────────┐
// │ DESYNC OPTIONS │
// └────────────────┘

// FakeTTLOptions sets the TTL of fake packets. The TTL is Default until the
// hop count to the server is learned, and the learned hop count minus 1 plus
// Offset after. Either way, it is then clamped to [Min, Max].
type FakeTTLOptions struct {
	Default uint8 // TTL while the hop count is unknown
	Offset  int8  // added to a learned hop count minus 1
	Min     uint8 // lower bound of the TTL
	Max     uint8 // upper bound of the TTL
}

// DesyncOptions groups the options that desynchronize traffic from DPI.
type DesyncOptions struct {
	FakeTTL FakeTTLOptions
	TLS     HTTPSOptions
	UDP     UDPOptions
	QUIC    QUICOptions
	// SafeSNI is the server name that fakes carry when they must not name
	// the real destination, such as the fake QUIC Initials. When the user
	// does not set it, serve picks one at startup and keeps the default if
	// none verifies; see Config.SetSafeSNI.
	SafeSNI string
}

// UnmarshalTOML reads the options of the [desync] table, which holds the
// keys of every kind of flow side by side: safe-sni, fake-ttl-*, tls-*,
// udp-* and quic-*.
func (o *DesyncOptions) UnmarshalTOML(data any) (err error) {
	m, ok := data.(map[string]any)
	if !ok {
		return fmt.Errorf("'desync' must be table type")
	}

	if err = o.FakeTTL.UnmarshalTOML(m); err != nil {
		return err
	}
	if err = o.TLS.UnmarshalTOML(m); err != nil {
		return err
	}
	if err = o.UDP.UnmarshalTOML(m); err != nil {
		return err
	}
	if err = o.QUIC.UnmarshalTOML(m); err != nil {
		return err
	}
	if p := findFrom(m, "safe-sni", parseStringFn(CheckHostname), &err); isOk(p, err) {
		o.SafeSNI = *p
	}
	return err
}

// MarshalJSON nests FakeTTL under a fake-ttl key, as in TOML, and reuses
// the TLS, UDP and QUIC marshalers.
func (o DesyncOptions) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		FakeTTL FakeTTLOptions `json:"fake-ttl"`
		TLS     HTTPSOptions   `json:"tls"`
		UDP     UDPOptions     `json:"udp"`
		QUIC    QUICOptions    `json:"quic"`
		SafeSNI string         `json:"safe-sni"`
	}{
		FakeTTL: o.FakeTTL,
		TLS:     o.TLS,
		UDP:     o.UDP,
		QUIC:    o.QUIC,
		SafeSNI: o.SafeSNI,
	})
}

// MarshalJSON writes the options under the names of their keys without
// the fake-ttl- prefix.
func (o FakeTTLOptions) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Default uint8 `json:"default"`
		Offset  int8  `json:"offset"`
		Min     uint8 `json:"min"`
		Max     uint8 `json:"max"`
	}{
		Default: o.Default,
		Offset:  o.Offset,
		Min:     o.Min,
		Max:     o.Max,
	})
}

// UnmarshalTOML reads the fake-ttl-* keys of a [desync] table or a
// [[desync.rules]] entry, and ignores its other keys.
func (o *FakeTTLOptions) UnmarshalTOML(data any) (err error) {
	v, ok := data.(map[string]any)
	if !ok {
		return fmt.Errorf("'desync' must be table type")
	}

	if p := findFrom(
		v,
		"fake-ttl-default",
		parseIntFn[uint8](checkUint8NonZero),
		&err,
	); isOk(
		p,
		err,
	) {
		o.Default = *p
	}
	if p := findFrom(
		v,
		"fake-ttl-min",
		parseIntFn[uint8](checkUint8NonZero),
		&err,
	); isOk(
		p,
		err,
	) {
		o.Min = *p
	}
	if p := findFrom(
		v,
		"fake-ttl-max",
		parseIntFn[uint8](checkUint8NonZero),
		&err,
	); isOk(p, err) {
		o.Max = *p
	}
	if p := findFrom(
		v,
		"fake-ttl-offset",
		parseIntFn[int8](checkInt8),
		&err,
	); isOk(
		p,
		err,
	) {
		o.Offset = *p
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
	// no longer option values: the query type follows the ipv6 option.
	// DNSQueryIPv6 (AAAA only) is not derived yet; it is kept for the record
	// types chosen by the host's IPv6 egress (see dnsQueryType).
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
	// derived from the ipv6 option of the same RuntimeConfig (see
	// dnsQueryType), and it is part of the DNS cache key.
	QType DNSQueryType `toml:"-"`
	// Timeout bounds each DNS lookup; it must be at least 1ms.
	Timeout time.Duration `toml:"timeout"`
}

// dnsQueryType returns the record types to query for a connection whose
// ipv6 option is ipv6.
//
// TODO(ipv6): with ipv6 on, pick the record types by the host's IPv6
// egress ("auto", Phase 5 of the IPv6 plan) instead of always both.
func dnsQueryType(ipv6 bool) DNSQueryType {
	if ipv6 {
		return DNSQueryAll
	}
	return DNSQueryIPv4
}

// MarshalJSON renders Addr as "host:port" (net.TCPAddr's default
// JSON dumps each field separately), Timeout via String() (e.g. "5s")
// and lets the enums use their MarshalText for string output. QType is
// left out: it follows the ipv6 option, which RuntimeConfig shows.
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

// ┌───────────────┐
// │ HTTPS OPTIONS │
// └───────────────┘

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

type HTTPSOptions struct {
	Split             TLSSplit      `toml:"split"`
	SplitDisorder     bool          `toml:"split-disorder"`
	FakePreflight     uint8         `toml:"fake-preflight"`
	FakeStutter       uint8         `toml:"fake-stutter"`
	FakePreflightData []byte        `toml:"fake-preflight-data"`
	FakeSeqOffset     int64         `toml:"fake-seq-offset"`
	FakeAckOffset     int64         `toml:"fake-ack-offset"`
	FakeBadMD5Sig     bool          `toml:"fake-bad-md5sig"`
	SynAckTimeout     time.Duration `toml:"syn-ack-timeout"`
	Skip              bool          `toml:"skip"`
}

// UsesFakes reports whether fake packets are sent: before the Client
// Hello (FakePreflight) or as copies of each of its segments (FakeStutter).
// Skip wins over both.
func (o HTTPSOptions) UsesFakes() bool {
	return !o.Skip && (o.FakePreflight > 0 || o.FakeStutter > 0)
}

// MarshalJSON omits FakePreflightData (a 64-byte buffer that's noise in trace
// logs), surfaces the fake-preflight-data length separately, and renders
// Split in the form the user writes it.
func (o HTTPSOptions) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Split                string `json:"split"`
		SplitDisorder        bool   `json:"split-disorder"`
		FakePreflight        uint8  `json:"fake-preflight"`
		FakeStutter          uint8  `json:"fake-stutter"`
		FakePreflightDataLen int    `json:"fake-preflight-data-len,omitempty"`
		FakeSeqOffset        int64  `json:"fake-seq-offset"`
		FakeAckOffset        int64  `json:"fake-ack-offset"`
		FakeBadMD5Sig        bool   `json:"fake-bad-md5sig"`
		SynAckTimeout        string `json:"syn-ack-timeout"`
		Skip                 bool   `json:"skip"`
	}{
		Split:                o.Split.String(),
		SplitDisorder:        o.SplitDisorder,
		FakePreflight:        o.FakePreflight,
		FakeStutter:          o.FakeStutter,
		FakePreflightDataLen: len(o.FakePreflightData),
		FakeSeqOffset:        o.FakeSeqOffset,
		FakeAckOffset:        o.FakeAckOffset,
		FakeBadMD5Sig:        o.FakeBadMD5Sig,
		SynAckTimeout:        o.SynAckTimeout.String(),
		Skip:                 o.Skip,
	})
}

// UnmarshalTOML reads the tls-* keys of a [desync] table or a
// [[desync.rules]] entry, and ignores its other keys.
func (o *HTTPSOptions) UnmarshalTOML(data any) (err error) {
	m, ok := data.(map[string]any)
	if !ok {
		return fmt.Errorf("'desync' must be table type")
	}

	parseSplit := func(v any) (TLSSplit, error) {
		s, err := parseStringFn(nil)(v)
		if err != nil {
			return TLSSplit{}, err
		}
		return ParseTLSSplit(s)
	}
	if p := findFrom(m, "tls-split", parseSplit, &err); isOk(p, err) {
		o.Split = *p
	}
	if p := findFrom(m, "tls-split-disorder", parseBoolFn(), &err); isOk(p, err) {
		o.SplitDisorder = *p
	}
	if p := findFrom(
		m,
		"tls-fake-preflight",
		parseIntFn[uint8](checkUint8),
		&err,
	); isOk(p, err) {
		o.FakePreflight = *p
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
		o.FakeStutter = *p
	}

	if data := findSliceFrom(
		m,
		"tls-fake-preflight-data",
		parseByteFn(nil),
		&err,
	); data != nil {
		o.FakePreflightData = data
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
		o.FakeSeqOffset = *p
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
		o.FakeAckOffset = *p
	}
	if p := findFrom(m, "tls-fake-bad-md5sig", parseBoolFn(), &err); isOk(p, err) {
		o.FakeBadMD5Sig = *p
	}
	if p := findFrom(
		m,
		"tls-syn-ack-timeout",
		parseIntFn[uint16](checkUint16),
		&err,
	); isOk(p, err) {
		o.SynAckTimeout = time.Duration(*p) * time.Millisecond
	}

	if p := findFrom(m, "tls-skip", parseBoolFn(), &err); isOk(p, err) {
		o.Skip = *p
	}

	return err
}

// ┌─────────────┐
// │ UDP OPTIONS │
// └─────────────┘

type UDPOptions struct {
	Skip              bool   `toml:"skip"`
	FakePreflight     uint8  `toml:"fake-preflight"`
	FakePreflightData []byte `toml:"fake-preflight-data"`
}

// UsesFakes reports whether UDP flows that are not QUIC get fake packets,
// which need the raw packet sender. Skip wins over FakePreflight.
func (o UDPOptions) UsesFakes() bool {
	return !o.Skip && o.FakePreflight > 0
}

// MarshalJSON omits the raw FakePreflightData bytes (default is 64 zeros,
// dumped as base64 they're trace-log noise) but surfaces the length
// so the user can tell whether a packet is configured.
func (o UDPOptions) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Skip                 bool  `json:"skip"`
		FakePreflight        uint8 `json:"fake-preflight"`
		FakePreflightDataLen int   `json:"fake-preflight-data-len,omitempty"`
	}{
		Skip:                 o.Skip,
		FakePreflight:        o.FakePreflight,
		FakePreflightDataLen: len(o.FakePreflightData),
	})
}

// UnmarshalTOML reads the udp-* keys of a [desync] table or a
// [[desync.rules]] entry, and ignores its other keys.
func (o *UDPOptions) UnmarshalTOML(data any) (err error) {
	m, ok := data.(map[string]any)
	if !ok {
		return fmt.Errorf("'desync' must be table type")
	}

	if p := findFrom(m, "udp-skip", parseBoolFn(), &err); isOk(p, err) {
		o.Skip = *p
	}
	if p := findFrom(
		m,
		"udp-fake-preflight",
		parseIntFn[uint8](checkUint8),
		&err,
	); isOk(p, err) {
		o.FakePreflight = *p
	}
	if data := findSliceFrom(
		m,
		"udp-fake-preflight-data",
		parseByteFn(nil),
		&err,
	); data != nil {
		o.FakePreflightData = data
	}

	return err
}

// ┌──────────────┐
// │ QUIC OPTIONS │
// └──────────────┘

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

// QUICOptions configures the UDP flows whose first datagram is a QUIC
// client Initial. They use these options instead of UDPOptions.
type QUICOptions struct {
	Skip          bool     `toml:"skip"           json:"skip"`
	Mode          QUICMode `toml:"mode"           json:"mode"`
	FakePreflight uint8    `toml:"fake-preflight" json:"fake-preflight"`
}

// UsesFakes reports whether QUIC flows get fake packets, which need the
// raw packet sender. Skip wins over Mode.
func (o QUICOptions) UsesFakes() bool {
	return !o.Skip && o.Mode == QUICModeFake && o.FakePreflight > 0
}

// Drops reports whether QUIC flows are dropped. Skip wins over Mode: a
// skipped QUIC flow is relayed as it is.
func (o QUICOptions) Drops() bool {
	return !o.Skip && o.Mode == QUICModeDrop
}

// UnmarshalTOML reads the quic-* keys of a [desync] table or a
// [[desync.rules]] entry, and ignores its other keys.
func (o *QUICOptions) UnmarshalTOML(data any) (err error) {
	m, ok := data.(map[string]any)
	if !ok {
		return fmt.Errorf("'desync' must be table type")
	}

	if p := findFrom(m, "quic-skip", parseBoolFn(), &err); isOk(p, err) {
		o.Skip = *p
	}
	if p := findFrom(
		m,
		"quic-mode",
		parseStringFn(checkOneOf(availableQUICModeValues...)),
		&err,
	); isOk(p, err) {
		o.Mode = mustParseQUICMode(*p)
	}
	if p := findFrom(
		m,
		"quic-fake-preflight",
		parseIntFn[uint8](checkUint8),
		&err,
	); isOk(p, err) {
		o.FakePreflight = *p
	}

	return err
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
