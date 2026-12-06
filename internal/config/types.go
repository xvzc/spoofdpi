package config

import (
	"encoding/json"
	"fmt"
	"net"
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
	// TODO(deprecated): spoofdpi uses the system's route since 'gateway'
	// was removed after v1.6.0. Remove this warning with --gateway
	// (cli.go), its legacyKeyPaths entry (legacy.go) and the note in
	// docs/user-guide/app.md.
	if _, ok := m["gateway"]; ok {
		AddWarnMsg("'gateway' is deprecated and ignored; spoofdpi uses the system's route")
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

// UnmarshalTOML reads the [desync] table: the safe-sni key and the
// fake-ttl, tls, udp and quic sub-tables.
func (o *DesyncOptions) UnmarshalTOML(data any) (err error) {
	m, ok := data.(map[string]any)
	if !ok {
		return fmt.Errorf("'desync' must be table type")
	}

	if v, ok := m["fake-ttl"]; ok {
		if err = o.FakeTTL.UnmarshalTOML(v); err != nil {
			return err
		}
	}
	if v, ok := m["tls"]; ok {
		if err = o.TLS.UnmarshalTOML(v); err != nil {
			return err
		}
	}
	if v, ok := m["udp"]; ok {
		if err = o.UDP.UnmarshalTOML(v); err != nil {
			return err
		}
	}
	if v, ok := m["quic"]; ok {
		if err = o.QUIC.UnmarshalTOML(v); err != nil {
			return err
		}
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

// MarshalJSON writes the options under the key names of the
// [desync.fake-ttl] table.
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

// UnmarshalTOML reads the [desync.fake-ttl] table.
func (o *FakeTTLOptions) UnmarshalTOML(data any) (err error) {
	v, ok := data.(map[string]any)
	if !ok {
		return fmt.Errorf("'fake-ttl' must be table type")
	}

	if p := findFrom(
		v,
		"default",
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
		"min",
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
		"max",
		parseIntFn[uint8](checkUint8NonZero),
		&err,
	); isOk(p, err) {
		o.Max = *p
	}
	if p := findFrom(
		v,
		"offset",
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
	if _, ok := m["qtype"]; ok {
		warnQTypeDeprecated("the rule")
	}
	// TODO(deprecated): DNS answers are always cached since the 'cache'
	// option was removed after v1.6.0. Remove this warning with
	// --dns-cache (cli.go) and its legacyKeyPaths entry (legacy.go).
	if _, ok := m["cache"]; ok {
		AddWarnMsg("'dns.cache' is deprecated and ignored; DNS answers are always cached")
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

// warnQTypeDeprecated warns that 'dns.qtype' is ignored, advising to set
// 'ipv6 = false' in [app] or in ipv6Scope, where the rule that set it takes
// ipv6.
//
// TODO(deprecated): the record types follow the ipv6 option since 'qtype'
// was removed after v1.6.0. Remove this warning with --dns-qtype (cli.go),
// its legacyKeyPaths entry (legacy.go) and its calls in
// DNSOptions.UnmarshalTOML and applyDNSRule (rules.go).
func warnQTypeDeprecated(ipv6Scope string) {
	AddWarnMsg(fmt.Sprintf(
		"'dns.qtype' is deprecated and ignored; "+
			"set 'ipv6 = false' in [app], or in %s, to resolve IPv4 addresses only",
		ipv6Scope,
	))
}

// ┌───────────────┐
// │ HTTPS OPTIONS │
// └───────────────┘

type HTTPSSplitModeType int

var availableHTTPSModeValues = []string{
	"sni",
	"random",
	"chunk",
	"first-byte",
	"custom",
	"none",
}

const (
	HTTPSSplitModeSNI HTTPSSplitModeType = iota
	HTTPSSplitModeRandom
	HTTPSSplitModeChunk
	HTTPSSplitModeFirstByte
	HTTPSSplitModeCustom
	HTTPSSplitModeNone
)

func (k HTTPSSplitModeType) String() string {
	return availableHTTPSModeValues[k]
}

func (k HTTPSSplitModeType) MarshalText() ([]byte, error) {
	return []byte(k.String()), nil
}

type SegmentFromType int

var availableSegmentFromValues = []string{"head", "sni"}

const (
	SegmentFromHead SegmentFromType = iota
	SegmentFromSNI
)

func (s SegmentFromType) String() string {
	return availableSegmentFromValues[s]
}

func (s SegmentFromType) MarshalText() ([]byte, error) {
	return []byte(s.String()), nil
}

type SegmentPlan struct {
	From  SegmentFromType `toml:"from"`
	At    int             `toml:"at"`
	Lazy  bool            `toml:"lazy"`
	Noise int             `toml:"noise"`
}

func (s *SegmentPlan) UnmarshalTOML(data any) (err error) {
	m, ok := data.(map[string]any)
	if !ok {
		return fmt.Errorf("segment must be table type")
	}

	if _, ok := m["from"]; !ok {
		return fmt.Errorf("field 'from' is required")
	}
	if p := findFrom(m, "from", parseStringFn(checkSegmentFrom), &err); isOk(p, err) {
		s.From = mustParseSegmentFromType(*p)
	}

	if _, ok := m["at"]; !ok {
		return fmt.Errorf("field 'at' is required")
	}
	if p := findFrom(m, "at", parseIntFn[int](nil), &err); isOk(p, err) {
		s.At = *p
	}

	if p := findFrom(m, "lazy", parseBoolFn(), &err); isOk(p, err) {
		s.Lazy = *p
	}

	if p := findFrom(m, "noise", parseIntFn[int](nil), &err); isOk(p, err) {
		s.Noise = *p
	}

	return err
}

// renamedKey returns the key to read for an option whose old name was
// old: key, unless only the old name is set. Using the old name warns;
// with both set, the old one is ignored with a warning.
func renamedKey(m map[string]any, key, old string) string {
	if _, ok := m[old]; !ok {
		return key
	}
	if _, both := m[key]; both {
		AddWarnMsg(fmt.Sprintf("'%s' is ignored because '%s' is set", old, key))
		return key
	}
	AddWarnMsg(fmt.Sprintf("'%s' is deprecated; rename to '%s'", old, key))
	return old
}

type HTTPSOptions struct {
	Disorder          bool               `toml:"disorder"`
	FakePreflight     uint8              `toml:"fake-preflight"`
	FakeStutter       uint8              `toml:"fake-stutter"`
	FakePreflightData []byte             `toml:"fake-preflight-data"`
	FakeSeqOffset     int64              `toml:"fake-seq-offset"`
	FakeAckOffset     int64              `toml:"fake-ack-offset"`
	FakeBadMD5Sig     bool               `toml:"fake-bad-md5sig"`
	SynAckTimeout     time.Duration      `toml:"syn-ack-timeout"`
	SplitMode         HTTPSSplitModeType `toml:"split-mode"`
	ChunkSize         uint8              `toml:"-"`
	Skip              bool               `toml:"skip"`
	CustomSplit       []SegmentPlan      `toml:"custom-split"`
}

// UsesFakes reports whether fake packets are sent: before the Client
// Hello (FakePreflight) or as copies of each of its segments (FakeStutter).
func (o HTTPSOptions) UsesFakes() bool {
	return o.FakePreflight > 0 || o.FakeStutter > 0
}

// MarshalJSON omits FakePreflightData (a 64-byte buffer that's noise in trace
// logs), surfaces the fake-preflight-data length separately, and renders
// CustomSplit as a compact "N items" count for the same reason
// MatchAttrs does — segment plans are static config the user defined,
// not something to re-dump on every match trace.
func (o HTTPSOptions) MarshalJSON() ([]byte, error) {
	out := struct {
		Disorder             bool               `json:"disorder"`
		FakePreflight        uint8              `json:"fake-preflight"`
		FakeStutter          uint8              `json:"fake-stutter"`
		FakePreflightDataLen int                `json:"fake-preflight-data-len,omitempty"`
		FakeSeqOffset        int64              `json:"fake-seq-offset"`
		FakeAckOffset        int64              `json:"fake-ack-offset"`
		FakeBadMD5Sig        bool               `json:"fake-bad-md5sig"`
		SynAckTimeout        string             `json:"syn-ack-timeout"`
		SplitMode            HTTPSSplitModeType `json:"split-mode"`
		ChunkSize            uint8              `json:"chunk-size"`
		Skip                 bool               `json:"skip"`
		CustomSplit          string             `json:"custom-split,omitempty"`
	}{
		Disorder:             o.Disorder,
		FakePreflight:        o.FakePreflight,
		FakeStutter:          o.FakeStutter,
		FakePreflightDataLen: len(o.FakePreflightData),
		FakeSeqOffset:        o.FakeSeqOffset,
		FakeAckOffset:        o.FakeAckOffset,
		FakeBadMD5Sig:        o.FakeBadMD5Sig,
		SynAckTimeout:        o.SynAckTimeout.String(),
		SplitMode:            o.SplitMode,
		ChunkSize:            o.ChunkSize,
		Skip:                 o.Skip,
	}
	if n := len(o.CustomSplit); n > 0 {
		out.CustomSplit = fmt.Sprintf("%d items", n)
	}
	return json.Marshal(out)
}

func (o *HTTPSOptions) UnmarshalTOML(data any) (err error) {
	m, ok := data.(map[string]any)
	if !ok {
		return fmt.Errorf("'tls' must be table type")
	}

	if p := findFrom(m, "disorder", parseBoolFn(), &err); isOk(p, err) {
		o.Disorder = *p
	}
	// TODO(deprecated): fake-count was renamed to fake-preflight after
	// v1.6.0; remove the fallback with --https-fake-count
	// (cli.go), its legacyKeyPaths entry (legacy.go) and the note in
	// docs/user-guide/tls.md.
	if p := findFrom(
		m,
		renamedKey(m, "fake-preflight", "fake-count"),
		parseIntFn[uint8](checkUint8),
		&err,
	); isOk(p, err) {
		o.FakePreflight = *p
	}

	if p := findFrom(
		m,
		"fake-stutter",
		parseIntFn[uint8](checkUint8),
		&err,
	); isOk(
		p,
		err,
	) {
		o.FakeStutter = *p
	}

	// TODO(deprecated): fake-packet was renamed to fake-preflight-data after
	// v1.6.1; remove the fallback with --https-fake-packet and
	// --udp-fake-packet (cli.go), its legacyKeyPaths entry (legacy.go) and
	// the note in docs/user-guide/tls.md.
	if data := findSliceFrom(
		m,
		renamedKey(m, "fake-preflight-data", "fake-packet"),
		parseByteFn(nil),
		&err,
	); data != nil {
		o.FakePreflightData = data
	}

	if p := findFrom(
		m,
		"fake-seq-offset",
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
		"fake-ack-offset",
		parseIntFn[int64](checkSeqOffset),
		&err,
	); isOk(
		p,
		err,
	) {
		o.FakeAckOffset = *p
	}
	if p := findFrom(m, "fake-bad-md5sig", parseBoolFn(), &err); isOk(p, err) {
		o.FakeBadMD5Sig = *p
	}
	if p := findFrom(
		m,
		"syn-ack-timeout",
		parseIntFn[uint16](checkUint16),
		&err,
	); isOk(p, err) {
		o.SynAckTimeout = time.Duration(*p) * time.Millisecond
	}

	// TODO(deprecated): chunk-size was folded into split-mode ("chunk:N")
	// after v1.6.0 and is only warned about; remove the warning with
	// --https-chunk-size (cli.go), its legacyKeyPaths entry (legacy.go) and
	// the note in docs/user-guide/tls.md.
	if _, ok := m["chunk-size"]; ok {
		AddWarnMsg(
			"'chunk-size' is no longer supported and is ignored; " +
				"use 'split-mode = \"chunk:N\"'",
		)
	}
	if p := findFrom(
		m,
		"split-mode",
		parseStringFn(checkHTTPSSplitMode),
		&err,
	); isOk(
		p,
		err,
	) {
		mode, size := mustParseSplitMode(*p)
		o.SplitMode = mode
		if size > 0 {
			o.ChunkSize = size
		}
	}
	if p := findFrom(m, "skip", parseBoolFn(), &err); isOk(p, err) {
		o.Skip = *p
	}

	// TODO(deprecated): custom-segments was renamed to custom-split after
	// v1.6.0; remove the fallback, its legacyKeyPaths entry (legacy.go) and
	// the note in docs/user-guide/tls.md.
	if plans := findStructSliceFrom[SegmentPlan](
		m,
		renamedKey(m, "custom-split", "custom-segments"),
		&err,
	); plans != nil {
		o.CustomSplit = plans
	}
	if err == nil && o.SplitMode == HTTPSSplitModeCustom &&
		len(o.CustomSplit) == 0 {
		err = fmt.Errorf("custom-split must be provided when split-mode is 'custom'")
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

func (o *UDPOptions) UnmarshalTOML(data any) (err error) {
	m, ok := data.(map[string]any)
	if !ok {
		return fmt.Errorf("'udp' must be table type")
	}

	if p := findFrom(m, "skip", parseBoolFn(), &err); isOk(p, err) {
		o.Skip = *p
	}
	// TODO(deprecated): fake-count was renamed to fake-preflight after
	// v1.6.0; remove the fallback with --udp-fake-count (cli.go), its
	// legacyKeyPaths entry (legacy.go) and the note in docs/user-guide/udp.md.
	if p := findFrom(
		m,
		renamedKey(m, "fake-preflight", "fake-count"),
		parseIntFn[uint8](checkUint8),
		&err,
	); isOk(p, err) {
		o.FakePreflight = *p
	}
	// TODO(deprecated): fake-packet was renamed to fake-preflight-data after
	// v1.6.1; remove the fallback with --udp-fake-packet (cli.go), its
	// legacyKeyPaths entry (legacy.go) and the note in docs/user-guide/udp.md.
	if data := findSliceFrom(
		m,
		renamedKey(m, "fake-preflight-data", "fake-packet"),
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

func (o *QUICOptions) UnmarshalTOML(data any) (err error) {
	m, ok := data.(map[string]any)
	if !ok {
		return fmt.Errorf("'quic' must be table type")
	}

	if p := findFrom(m, "skip", parseBoolFn(), &err); isOk(p, err) {
		o.Skip = *p
	}
	if p := findFrom(
		m,
		"mode",
		parseStringFn(checkOneOf(availableQUICModeValues...)),
		&err,
	); isOk(p, err) {
		o.Mode = mustParseQUICMode(*p)
	}
	if p := findFrom(
		m,
		"fake-preflight",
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

type Rule struct {
	Name     string      `toml:"name"     json:"name"`
	Priority uint16      `toml:"priority" json:"priority"`
	Match    *MatchAttrs `toml:"match"    json:"match,omitempty"`
	// IPv6 is the rule's own ipv6, nil when the rule does not set it.
	// Config.IPv6 holds the value the rule applies, inherited when nil.
	IPv6   *bool         `toml:"ipv6" json:"ipv6,omitempty"`
	Config RuntimeConfig `toml:"-"    json:"config"`
	// set holds the dotted path, relative to the rule, of every option that
	// the rule's own TOML sets; see isSet.
	set map[string]bool
}

// isSet reports whether the rule's own TOML sets the option at the dotted
// path key, relative to the rule (such as "desync.safe-sni"), or any option
// below it, as Config.IsSet does. An option the rule inherits from the base
// config is not set by the rule.
func (r *Rule) isSet(key string) bool {
	return r != nil && hasKeyPath(r.set, key)
}

// IPv4Only reports whether r keeps its connections to IPv4 addresses: it
// sets ipv6 = false itself. A nil rule, and a rule that inherits ipv6, do
// not, so they still connect to IPv6 literals.
func (r *Rule) IPv4Only() bool {
	return r != nil && r.IPv6 != nil && !*r.IPv6
}

// UnmarshalTOML decodes the standalone fields of a Rule. The per-section
// config overrides (dns/desync/connection) are NOT decoded here —
// resolveRules in load.go handles them so it can pre-fill from the
// finalized base RuntimeConfig before overlaying the rule's TOML.
func (r *Rule) UnmarshalTOML(data any) (err error) {
	m, ok := data.(map[string]any)
	if !ok {
		return fmt.Errorf("'rule' must be table type")
	}

	if p := findFrom(m, "name", parseStringFn(nil), &err); isOk(p, err) {
		r.Name = *p
	}
	if p := findFrom(m, "priority", parseIntFn[uint16](checkUint16), &err); isOk(p, err) {
		r.Priority = *p
	}
	// Only the rule's own setting: Config.IPv6, like the other config
	// sections, is resolved by resolveRules.
	if p := findFrom(m, "ipv6", parseBoolFn(), &err); isOk(p, err) {
		r.IPv6 = p
	}
	r.Match = findStructFrom[MatchAttrs](m, "match", &err)

	return
}

// Clone returns a shallow copy of r. Matchers use this so callers receive
// a rule they can't accidentally mutate back into the matcher's state.
func (r *Rule) Clone() *Rule {
	if r == nil {
		return nil
	}
	c := *r
	return &c
}

// JSON returns the rule serialized for trace logging. Per-section
// MarshalJSON handles enum-as-string, addr-as-"host:port",
// duration-as-string, IPNet-as-CIDR, and elides large fake-preflight-data
// buffers in favor of a length, so the output is compact and
// human-readable on a single line.
func (r *Rule) JSON() []byte {
	b, _ := json.Marshal(r)
	return b
}

// MustParseLogLevel keeps the legacy string-to-zerolog conversion exported
// for callers that previously normalised log levels via this helper.
var _ = strings.ToLower
