package config

import (
	"fmt"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/rs/zerolog"
)

func MustParseHexCSV(data []byte) string {
	if len(data) == 0 {
		return ""
	}

	var sb strings.Builder
	// Pre-allocate buffer: "0xHH" (4) + ", " (2) = 6 bytes per element roughly
	sb.Grow(len(data) * 6)

	for i, b := range data {
		if i > 0 {
			sb.WriteString(", ")
		}
		fmt.Fprintf(&sb, "0x%02x", b)
	}

	return sb.String()
}

func MustParseBytes(s string) []byte {
	if err := checkHexBytesStr(s); err != nil {
		panic(err)
	}

	parts := strings.Split(s, ",")

	result := make([]byte, 0, len(parts))

	for _, part := range parts {
		trimmed := strings.TrimSpace(part)

		if trimmed == "" {
			continue
		}

		val, _ := strconv.ParseUint(trimmed, 0, 8)
		result = append(result, byte(val))
	}

	return result
}

func MustParseTCPAddr(s string) net.TCPAddr {
	addr := net.TCPAddr{}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		panic(err)
	}

	addr.IP = net.ParseIP(host)
	addr.Port, err = strconv.Atoi(port)
	if err != nil {
		panic(err)
	}

	return addr
}

func MustParseLogLevel(s string) zerolog.Level {
	level, err := zerolog.ParseLevel(s)
	if err != nil {
		panic(fmt.Sprintf("cannot parse %q to LogLevel", s))
	}

	return level
}

func MustParseServerModeType(s string) AppModeType {
	switch s {
	case "http":
		return AppModeHTTP
	case "socks5":
		return AppModeSOCKS5
	case "tun":
		return AppModeTUN
	default:
		panic(fmt.Sprintf("cannot parse %q to ServerModeType", s))
	}
}

func MustParseDNSModeType(s string) DNSModeType {
	switch s {
	case "udp":
		return DNSModeUDP
	case "system":
		return DNSModeSystem
	case "https":
		return DNSModeHTTPS
	default:
		panic(fmt.Sprintf("cannot parse %q to DNSModeType", s))
	}
}

// DefaultChunkSize is the chunk size of "mode=chunk" without a size.
const DefaultChunkSize = 35

// maxSplitPosition bounds the numbers of a pos item. A Client Hello is far
// shorter, and the bound keeps Max-Min+1 from overflowing when a position
// is drawn.
const maxSplitPosition = math.MaxUint16

// ParseTLSSplit parses a split value: "mode=<mode>" followed by
// ":key=value" pairs, such as "mode=chunk:size=35..40" or
// "mode=custom:pos=1,sni-1..3,end-10". chunk takes size (1-255, default
// DefaultChunkSize), and custom takes pos, a comma-separated list of
// positions it requires.
func ParseTLSSplit(s string) (TLSSplit, error) {
	modeField, params, hasParams := strings.Cut(s, ":")
	name, ok := strings.CutPrefix(modeField, "mode=")
	if !ok {
		return TLSSplit{}, fmt.Errorf("split '%s' must start with 'mode='", s)
	}
	mode := slices.Index(availableTLSSplitModeValues, name)
	if mode < 0 {
		return TLSSplit{}, fmt.Errorf(
			"split mode '%s' is invalid (allowed: %s)",
			name, strings.Join(availableTLSSplitModeValues, ", "),
		)
	}
	split := TLSSplit{Mode: TLSSplitMode(mode)}

	values := map[string]string{}
	if hasParams {
		for pair := range strings.SplitSeq(params, ":") {
			key, value, ok := strings.Cut(pair, "=")
			if !ok {
				return TLSSplit{}, fmt.Errorf("split option '%s' must be key=value", pair)
			}
			switch {
			case key == "size" && split.Mode == TLSSplitChunk:
			case key == "pos" && split.Mode == TLSSplitCustom:
			default:
				return TLSSplit{}, fmt.Errorf(
					"split option '%s' is invalid for mode '%s'", key, name,
				)
			}
			if _, dup := values[key]; dup {
				return TLSSplit{}, fmt.Errorf("split option '%s' is given twice", key)
			}
			values[key] = value
		}
	}

	switch split.Mode {
	case TLSSplitChunk:
		lo, hi := DefaultChunkSize, DefaultChunkSize
		if size, ok := values["size"]; ok {
			var err error
			if lo, hi, err = parseRange(size, 1, math.MaxUint8); err != nil {
				return TLSSplit{}, fmt.Errorf("split size '%s': %w", size, err)
			}
		}
		for n := lo; n <= hi; n++ {
			split.ChunkSizes = append(split.ChunkSizes, n)
		}
	case TLSSplitCustom:
		pos, ok := values["pos"]
		if !ok {
			return TLSSplit{}, fmt.Errorf("split mode 'custom' needs pos")
		}
		for item := range strings.SplitSeq(pos, ",") {
			plan, err := parseSegmentPlan(item)
			if err != nil {
				return TLSSplit{}, fmt.Errorf("split pos '%s': %w", item, err)
			}
			split.Positions = append(split.Positions, plan)
		}
	}
	return split, nil
}

// parseSegmentPlan parses one pos item: "N", "N..M", "<anchor>", or
// "<anchor><+|-><N|N..M>". The sign applies to the whole range.
func parseSegmentPlan(item string) (SegmentPlan, error) {
	nameLen := strings.IndexFunc(item, func(r rune) bool { return r < 'a' || r > 'z' })
	if nameLen < 0 {
		nameLen = len(item)
	}
	if nameLen == 0 {
		if strings.HasPrefix(item, "-") {
			return SegmentPlan{}, fmt.Errorf(
				"a negative position needs an anchor, such as end%s", item,
			)
		}
		lo, hi, err := parseRange(item, 0, maxSplitPosition)
		return SegmentPlan{Anchor: SegmentAnchorStart, Min: lo, Max: hi}, err
	}

	// The start has no name: a bare number counts from it.
	anchor := slices.Index(availableSegmentAnchorValues, item[:nameLen])
	if anchor <= int(SegmentAnchorStart) {
		return SegmentPlan{}, fmt.Errorf(
			"anchor '%s' is invalid (allowed: %s)",
			item[:nameLen], strings.Join(availableSegmentAnchorValues[1:], ", "),
		)
	}
	plan := SegmentPlan{Anchor: SegmentAnchor(anchor)}
	offset := item[nameLen:]
	if offset == "" {
		return plan, nil
	}

	sign := offset[0]
	if sign != '+' && sign != '-' {
		return SegmentPlan{}, fmt.Errorf("anchor must be followed by + or -")
	}
	lo, hi, err := parseRange(offset[1:], 0, maxSplitPosition)
	if err != nil {
		return SegmentPlan{}, err
	}
	if sign == '-' {
		lo, hi = -hi, -lo
	}
	plan.Min, plan.Max = lo, hi
	return plan, nil
}

// parseRange parses "N" or "N..M" of unsigned decimal numbers within
// [mini, maxi], with N <= M. "N" is the range N..N.
func parseRange(s string, mini, maxi int) (lo, hi int, err error) {
	loStr, hiStr, isRange := strings.Cut(s, "..")
	if lo, err = parseBoundedUint(loStr, mini, maxi); err != nil {
		return 0, 0, err
	}
	if !isRange {
		return lo, lo, nil
	}
	if hi, err = parseBoundedUint(hiStr, mini, maxi); err != nil {
		return 0, 0, err
	}
	if lo > hi {
		return 0, 0, fmt.Errorf("range %d..%d is reversed", lo, hi)
	}
	return lo, hi, nil
}

// parseBoundedUint parses s, digits only, as a number within [mini, maxi].
func parseBoundedUint(s string, mini, maxi int) (int, error) {
	if s == "" ||
		strings.IndexFunc(s, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return 0, fmt.Errorf("'%s' is not an unsigned number", s)
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < mini || v > maxi {
		return 0, fmt.Errorf("'%s' is out of range (allowed: %d-%d)", s, mini, maxi)
	}
	return v, nil
}

type Integer interface {
	~int | ~int8 | ~int16 | ~int32 | ~int64 |
		~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64 | ~uintptr
}

func parseIntFn[T Integer](validator func(int64) error) func(any) (T, error) {
	return func(v any) (T, error) {
		i64, ok := v.(int64)
		if !ok {
			return 0, fmt.Errorf("expected int64, got %T", v)
		}

		if validator != nil {
			if err := validator(i64); err != nil {
				return 0, err
			}
		}

		return T(i64), nil
	}
}

func parseStringFn(validator func(string) error) func(any) (string, error) {
	return func(v any) (string, error) {
		s, ok := v.(string)
		if !ok {
			return "", fmt.Errorf("expected string, got %T", v)
		}

		if validator != nil {
			if err := validator(s); err != nil {
				return "", err
			}
		}
		return s, nil
	}
}

func parseBoolFn() func(any) (bool, error) {
	return func(v any) (bool, error) {
		b, ok := v.(bool)
		if !ok {
			return false, fmt.Errorf("expected bool, got %T", v)
		}
		return b, nil
	}
}

func parseByteFn(validator func(byte) error) func(any) (byte, error) {
	return func(v any) (byte, error) {
		i64, ok := v.(int64)
		if !ok {
			return 0, fmt.Errorf("expected integer for byte, got %T", v)
		}

		if i64 < 0 || i64 > 255 {
			return 0, fmt.Errorf("value %d out of byte range (0-255)", i64)
		}

		val := byte(i64)

		if validator != nil {
			if err := validator(val); err != nil {
				return 0, err
			}
		}

		return val, nil
	}
}
