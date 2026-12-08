//go:build linux

package netconfig

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/ipv6"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/netif"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
	"github.com/xvzc/spoofdpi/internal/sysnet/tables"
)

type tunNetworkInfoLinux struct {
	// CaptureTableID is the table whose routes lead into the TUN.
	CaptureTableID uint32
	TUNName        string
	TUNIndex       int
	// PhysIfaceIP, TunLocalIP and TunRemoteIP are the zero Addr on an
	// IPv6-only network.
	PhysIfaceIP netip.Addr
	TunLocalIP  netip.Addr
	TunRemoteIP netip.Addr
	// MainRulePref, FromRulePref and CaptureRulePref are the prefs of the
	// IPv4 rules, in ascending order and consecutive. They are 0 on an
	// IPv6-only network.
	MainRulePref    uint32
	FromRulePref    uint32
	CaptureRulePref uint32
	// IPv6FromRulePrefs, IPv6MainRulePref and IPv6CaptureRulePref are the
	// prefs of the IPv6 rules, in ascending order and consecutive. They are
	// empty and 0 when IPv6 is not routed into the TUN.
	IPv6FromRulePrefs   []uint32
	IPv6MainRulePref    uint32
	IPv6CaptureRulePref uint32
	// IPv6FromPrefixes are the prefixes of the IPv6 egress interface that
	// the IPv6 from rules cover, one per pref of IPv6FromRulePrefs. Without
	// them the TUN netstack refuses IPv6.
	IPv6FromPrefixes []netip.Prefix
	// NAT64Prefixes are the NAT64 prefixes that the IPv6 capture routes
	// into the TUN besides ipv6.GlobalUnicast.
	NAT64Prefixes   []netip.Prefix
	IPv6Enabled     bool
	HasIPv6Egress   bool
	TunIPv6Disabled bool
	// IPv6Only reports an IPv6-only network: there is no IPv4 egress, so
	// no IPv4 job is built and the IPv6 jobs are required.
	IPv6Only bool
}

// allocateCaptureTableID allocates the capture table ID once per process.
// Every call returns the result of the first one, error included.
var allocateCaptureTableID = sync.OnceValues(findAvailableTableID)

func collectNetworkInfo(
	netConfig *TUN,
	tunName string,
) (*tunNetworkInfoLinux, error) {
	tunIface, err := net.InterfaceByName(tunName)
	if err != nil {
		return nil, fmt.Errorf("failed to look up interface %s: %w", tunName, err)
	}
	captureTableID, err := allocateCaptureTableID()
	if err != nil {
		return nil, fmt.Errorf("failed to allocate routing table ID: %w", err)
	}

	ipv6Only := netConfig.egress4 == nil
	var ipv4 ipv4Info
	if !ipv6Only {
		if ipv4, err = collectIPv4Info(netConfig); err != nil {
			return nil, err
		}
	}

	// Runs before the TUN routes exist, so it sees the system's own route.
	hasIPv6Egress := route.IPv6Egress()
	tunIPv6Disabled := ipv6Disabled(
		fmt.Sprintf("/proc/sys/net/ipv6/conf/%s/disable_ipv6", tunName),
	)
	if ipv6Only {
		err := checkIPv6OnlyRoutable(
			netConfig.egress6 != nil,
			hasIPv6Egress,
			tunIPv6Disabled,
		)
		if err != nil {
			return nil, err
		}
	}

	var ipv6Prefs []uint32
	var ipv6FromPrefixes []netip.Prefix
	if netConfig.egress6 != nil && hasIPv6Egress && !tunIPv6Disabled {
		ipv6FromPrefixes = ipv6EgressPrefixes(
			netConfig.logger,
			netConfig.egress6.Iface,
			tunIface.Index,
		)
		if ipv6Only {
			err := checkIPv6OnlyFromPrefixes(ipv6FromPrefixes, netConfig.egress6.Iface.Name)
			if err != nil {
				return nil, err
			}
		}
		ipv6Prefs, err = ipv6RulePrefs(
			netConfig.logger,
			tables.Rules,
			2+len(ipv6FromPrefixes),
			ipv6Only,
		)
		if err != nil {
			return nil, err
		}
		if ipv6Prefs == nil {
			ipv6FromPrefixes = nil
		}
	}
	prefs := assignRulePrefs(ipv4.prefs, ipv6Prefs)

	return &tunNetworkInfoLinux{ //exhaustruct:enforce
		CaptureTableID:      captureTableID,
		TUNName:             tunName,
		TUNIndex:            tunIface.Index,
		PhysIfaceIP:         ipv4.physIfaceIP,
		TunLocalIP:          ipv4.tunLocalIP,
		TunRemoteIP:         ipv4.tunRemoteIP,
		MainRulePref:        prefs.main,
		FromRulePref:        prefs.from,
		CaptureRulePref:     prefs.capture,
		IPv6MainRulePref:    prefs.ipv6Main,
		IPv6FromRulePrefs:   prefs.ipv6From,
		IPv6CaptureRulePref: prefs.ipv6Capture,
		IPv6FromPrefixes:    ipv6FromPrefixes,
		NAT64Prefixes:       netConfig.nat64,
		IPv6Enabled:         netConfig.egress6 != nil,
		HasIPv6Egress:       hasIPv6Egress,
		TunIPv6Disabled:     tunIPv6Disabled,
		IPv6Only:            ipv6Only,
	}, nil
}

// ipv4Info is what collectNetworkInfo collects for IPv4.
type ipv4Info struct {
	physIfaceIP netip.Addr
	tunLocalIP  netip.Addr
	tunRemoteIP netip.Addr
	// prefs are the three prefs of the IPv4 rules, in ascending order.
	prefs []uint32
}

// collectIPv4Info collects the IPv4 addresses and rule prefs of netConfig,
// which has an IPv4 egress.
func collectIPv4Info(netConfig *TUN) (ipv4Info, error) {
	physIfaceName := netConfig.egress4.Iface.Name

	physIfaceIP, err := getInterfaceIP(physIfaceName)
	if err != nil {
		return ipv4Info{}, fmt.Errorf("failed to get IP address for interface %s: %w",
			physIfaceName,
			err,
		)
	}

	cidr, err := route.FindSafeCIDR()
	if err != nil {
		return ipv4Info{}, fmt.Errorf("failed to find safe subnet: %w", err)
	}

	tunLocalIP, err := addrInCIDR(cidr, 1)
	if err != nil {
		return ipv4Info{}, err
	}
	tunRemoteIP, err := addrInCIDR(cidr, 2)
	if err != nil {
		return ipv4Info{}, err
	}

	ipv4Rules, err := tables.Rules(netutil.FamilyV4)
	if err != nil {
		return ipv4Info{}, fmt.Errorf("failed to list IPv4 rules: %w", err)
	}
	ipv4Prefs, ahead, err := freeRulePrefs(ipv4Rules, 3)
	if err != nil {
		return ipv4Info{}, fmt.Errorf("failed to choose IPv4 rule prefs: %w", err)
	}
	warnRulesAhead(netConfig.logger, "IPv4", ahead)
	return ipv4Info{
		physIfaceIP: physIfaceIP,
		tunLocalIP:  tunLocalIP,
		tunRemoteIP: tunRemoteIP,
		prefs:       ipv4Prefs,
	}, nil
}

// checkIPv6OnlyRoutable returns an error when IPv6 cannot be routed into
// the TUN on an IPv6-only network, where TUN mode carries nothing without
// it: IPv6 is off (ipv6On), the host has no IPv6 route to the internet
// (hasIPv6Egress), or IPv6 is disabled on the TUN (tunIPv6Disabled).
func checkIPv6OnlyRoutable(ipv6On, hasIPv6Egress, tunIPv6Disabled bool) error {
	switch {
	case !ipv6On:
		return errors.New("IPv6-only network: TUN mode needs an IPv6 egress")
	case !hasIPv6Egress:
		return errors.New("IPv6-only network: no IPv6 route to the internet was found")
	case tunIPv6Disabled:
		return fmt.Errorf(
			"IPv6-only network: IPv6 is disabled on %s (disable_ipv6 is 1)",
			linuxTUNName,
		)
	}
	return nil
}

// addrInCIDR returns the nth address of cidr.
func addrInCIDR(cidr string, n int) (netip.Addr, error) {
	s, err := route.AddrInCIDR(cidr, n)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("failed to get %dth ip in %s: %w", n, cidr, err)
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("failed to get %dth ip in %s: %w", n, cidr, err)
	}
	return addr, nil
}

// checkIPv6OnlyFromPrefixes returns an error when prefixes, the IPv6
// prefixes of the egress interface named egressName that the IPv6 from
// rules cover, are none on an IPv6-only network: the TUN netstack would
// then refuse IPv6, and TUN mode carry nothing. ipv6EgressPrefixes has
// logged why.
func checkIPv6OnlyFromPrefixes(prefixes []netip.Prefix, egressName string) error {
	if len(prefixes) > 0 {
		return nil
	}
	return fmt.Errorf(
		"IPv6-only network: the TUN cannot forward IPv6 from %s, "+
			"as the warning above tells",
		egressName,
	)
}

// ipv6RulePrefs returns the n prefs of the IPv6 rules, which rules dumps,
// as tables.Rules does. When they cannot be chosen, it fails if required,
// as on an IPv6-only network, and otherwise returns nil with a warning:
// IPv6 is optional in TUN mode then, so this does not fail it.
func ipv6RulePrefs(
	logger zerolog.Logger,
	rules func(netutil.Family) ([]tables.Rule, error),
	n int,
	required bool,
) ([]uint32, error) {
	fail := func(err error, what string) ([]uint32, error) {
		if required {
			return nil, fmt.Errorf("%s: %w", what, err)
		}
		logger.Warn().
			Err(err).
			Msg(what + "; IPv6 is not routed into the TUN")
		return nil, nil
	}
	dump, err := rules(netutil.FamilyV6)
	if err != nil {
		return fail(err, "failed to list IPv6 rules")
	}
	prefs, ahead, err := freeRulePrefs(dump, n)
	if err != nil {
		return fail(err, "failed to choose IPv6 rule prefs")
	}
	warnRulesAhead(logger, "IPv6", ahead)
	return prefs, nil
}

// ipv6EgressPrefixes returns the prefixes of the addresses of egress, the
// IPv6 egress interface, that the IPv6 from rules cover (see
// ipv6FromPrefixes). It returns none, with a warning, when an address dump
// fails: the TUN netstack then refuses IPv6.
func ipv6EgressPrefixes(
	logger zerolog.Logger,
	egress net.Interface,
	tunIndex int,
) []netip.Prefix {
	addrs, err := systemNetlink{}.InterfaceAddrs()
	if err != nil {
		logger.Warn().Err(err).Msg("failed to list interface addresses; IPv6 is refused")
		return nil
	}
	egressAddrs, err := egress.Addrs()
	if err != nil {
		logger.Warn().
			Err(err).
			Msgf("failed to list the addresses of %s; IPv6 is refused", egress.Name)
		return nil
	}
	var egressPrefixes []netip.Prefix
	for _, a := range egressAddrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipnet.IP)
		if !ok {
			continue
		}
		bits, _ := ipnet.Mask.Size()
		egressPrefixes = append(egressPrefixes, netip.PrefixFrom(ip.Unmap(), bits))
	}
	return ipv6FromPrefixes(
		logger,
		egress.Name,
		egressPrefixes,
		addrs,
		tunIndex,
		interfaceName,
	)
}

// ipv6FromPrefixes returns the prefixes of egressAddrs, the addresses of the
// IPv6 egress interface named egressName, that the IPv6 from rules cover
// (see ipv6SourcePrefixes). It returns none, with a warning, when an
// interface of addrs other than the TUN with tunIndex has an address in
// tunULASite or one of the prefixes overlaps it, which makes the TUN's
// address ambiguous, or when egressAddrs hold no such address: the TUN
// netstack then refuses IPv6. nameOf names an
// interface by its index for the warning.
func ipv6FromPrefixes(
	logger zerolog.Logger,
	egressName string,
	egressAddrs []netip.Prefix,
	addrs map[int][]netip.Addr,
	tunIndex int,
	nameOf func(index int) string,
) []netip.Prefix {
	if index, found := ulaConflict(addrs, tunIndex); found {
		logger.Warn().Msgf("interface %s has an address in %s, which the TUN "+
			"interface uses; IPv6 is refused", nameOf(index), tunULASite)
		return nil
	}
	prefixes := ipv6SourcePrefixes(egressAddrs)
	if len(prefixes) == 0 {
		logger.Warn().Msgf("no IPv6 address on %s; IPv6 is refused", egressName)
	}
	for _, p := range prefixes {
		if p.Overlaps(tunULASite) {
			logger.Warn().Msgf("the IPv6 prefix %s of %s overlaps %s, which the TUN "+
				"interface uses; IPv6 is refused", p, egressName, tunULASite)
			return nil
		}
	}
	return prefixes
}

// interfaceName returns the name of the interface with index, or the index
// when it cannot be looked up.
func interfaceName(index int) string {
	if iface, err := net.InterfaceByIndex(index); err == nil {
		return iface.Name
	}
	return fmt.Sprint(index)
}

// warnRulesAhead warns that TUN mode's rules come before the rules ahead,
// which were installed earlier and would otherwise come first.
func warnRulesAhead(logger zerolog.Logger, family string, ahead []tables.Rule) {
	if len(ahead) == 0 {
		return
	}
	lines := make([]string, 0, len(ahead))
	for _, r := range ahead {
		lines = append(lines, r.String())
	}
	logger.Warn().
		Strs("rules", lines).
		Msgf("no room for TUN mode's %s rules after the existing ones; "+
			"they are placed before these rules", family)
}

// jobsFor builds the jobs that route traffic into the TUN interface named
// tunName, which must exist.
func (n *TUN) jobsFor(
	tunName string,
) ([]NetworkJob, error) {
	err := checkRuleProtocol(
		func() ([]tables.Rule, error) { return tables.Rules(netutil.FamilyV4) },
		tables.RuleProtocolSupported,
		kernelRelease,
	)
	if err != nil {
		return nil, err
	}
	info, err := collectNetworkInfo(n, tunName)
	if err != nil {
		return nil, err
	}
	recordThisRun(info)
	return buildJobs(info, &n.ipv6, n.logger), nil
}

// checkRuleProtocol returns an error when the kernel cannot hold TUN
// mode's rules as tagged rules: it has no policy routing, shows no IPv4
// rule, or drops the protocol tag of rules, as kernels before 4.17 do
// without an error, so that the next start could not tell TUN mode's rules
// from others to remove them after a crash. rules dumps the IPv4 rules,
// supported is tables.RuleProtocolSupported, and release returns the
// kernel's version for the errors.
func checkRuleProtocol(
	rules func() ([]tables.Rule, error),
	supported func() (bool, error),
	release func() string,
) error {
	dump, err := rules()
	switch {
	case errors.Is(err, syscall.EAFNOSUPPORT):
		return fmt.Errorf(
			"TUN mode needs policy routing (CONFIG_IP_MULTIPLE_TABLES), "+
				"which kernel %s lacks: %w",
			release(),
			err,
		)
	case err != nil:
		return fmt.Errorf("failed to list IPv4 rules: %w", err)
	case len(dump) == 0:
		return fmt.Errorf(
			"TUN mode needs the kernel's IPv4 rules, such as "+
				"\"from all lookup main\", but kernel %s shows none",
			release(),
		)
	}
	ok, err := supported()
	if err != nil {
		return fmt.Errorf("failed to check the kernel's rule protocol support: %w", err)
	}
	if !ok {
		return fmt.Errorf(
			"TUN mode's network configuration needs Linux 4.17 or later, "+
				"which keeps the protocol tag of routing rules; this kernel is %s",
			release(),
		)
	}
	return nil
}

// kernelRelease returns the kernel's release, such as 6.18.0, or "unknown".
func kernelRelease() string {
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(b))
}

// buildJobs returns the jobs that route traffic into the TUN described by
// info. Every rule and route they add carries captureProtocol, so a later
// run can find them after a crash (see CleanLeftovers). sw is the switch
// that lets the TUN netstack forward IPv6, and logger logs what it does
// with IPv6 once capture starts.
//
// The main table is left untouched. Unmarked traffic is captured by a rule
// that looks up the capture table, whose default route leads into the TUN.
// A rule before it looks up main with its default route suppressed, so the
// more specific routes in main, such as the local subnets, still win.
// The capture rule matches only packets whose mark is 0, so packets that
// carry any mark skip it and follow the system's other rules. That covers
// sockets marked with egressFwmark, which leave by the main table's routes,
// and the tunnel packets of a VPN such as wg-quick, which marks its own.
//
// The capture rule, the anchor of the leftover search, goes first: while
// the capture table is empty, it captures nothing. The rules before it
// follow, and capture starts with the route in the capture table, last.
// A run that crashes halfway so leaves the anchor behind with the rest.
//
// On an IPv6-only network (info.IPv6Only), no IPv4 job is built, and the
// IPv6 jobs are required: the IPv6 capture rule is the first rule, and so
// the anchor.
func buildJobs(
	info *tunNetworkInfoLinux,
	sw *ipv6Switch,
	logger zerolog.Logger,
) []NetworkJob {
	var jobs []NetworkJob
	ipv6 := info.IPv6Enabled && info.HasIPv6Egress && !info.TunIPv6Disabled &&
		info.IPv6MainRulePref != 0

	if !info.IPv6Only {
		addr := netif.Address{
			Index:        info.TUNIndex,
			Local:        info.TunLocalIP,
			Peer:         info.TunRemoteIP,
			PrefixLength: info.TunRemoteIP.BitLen(),
		}
		jobs = append(jobs, NetworkJob{
			Description: "configure TUN interface address",
			Apply:       addressAction{add: true, addr: addr, dev: info.TUNName},
			Reset:       addressAction{add: false, addr: addr, dev: info.TUNName},
		})
	}

	// The kernel would give the TUN a link-local address once it is up,
	// which the TUN netstack does not need. It only stops doing so when told
	// before the link goes up. The TUN goes away with this run, so there is
	// nothing to reset, and IPv6 works without it, on an IPv6-only network
	// too: without it, the kernel's own IPv6 messages reach the TUN, whose
	// netstack drops them.
	if ipv6 {
		jobs = append(jobs, NetworkJob{
			Description: "turn off IPv6 address generation on the TUN interface",
			Apply:       addrGenModeNoneAction{index: info.TUNIndex, dev: info.TUNName},
			Optional:    true,
		})
	}

	jobs = append(jobs, NetworkJob{
		Description: "bring TUN interface up",
		Apply:       linkAction{up: true, index: info.TUNIndex, dev: info.TUNName},
		Reset:       linkAction{up: false, index: info.TUNIndex, dev: info.TUNName},
	})

	if !info.IPv6Only {
		jobs = append(jobs, ipv4CaptureJobs(info)...)
	}

	if ipv6 {
		jobs = append(jobs, ipv6Jobs(info, sw, logger)...)
	}
	return jobs
}

// ipv4CaptureJobs returns the jobs that route IPv4 into the TUN described
// by info, the capture rule first.
func ipv4CaptureJobs(info *tunNetworkInfoLinux) []NetworkJob {
	var jobs []NetworkJob
	table := info.CaptureTableID

	jobs = append(jobs, ruleJob(
		"add capture rule for unmarked traffic",
		captureRule(netutil.FamilyV4, info.CaptureRulePref, table),
	))

	jobs = append(jobs, ruleJob(
		"add rule for the main table without its default route",
		mainLookupRule(netutil.FamilyV4, info.MainRulePref),
	))

	// Traffic from the physical interface's address looks up main in full,
	// before the capture rule. spoofdpi's own sockets carry the mark and
	// skip the capture rule anyway, but the reverse-path lookup of their
	// replies does not: it has mark 0 and the reply's destination, the
	// physical address, as its source. Under strict reverse-path filtering,
	// such as NixOS's nftables "fib saddr . mark . iif", that lookup would
	// otherwise resolve to the TUN, and the replies would be dropped.
	jobs = append(jobs, ruleJob(
		"add policy routing rule",
		fromRule(info.FromRulePref, info.PhysIfaceIP),
	))

	// Capture starts with this route, so it goes last.
	jobs = append(jobs, routeJob(
		"add default route to capture table",
		captureRoute(netutil.FamilyV4, table, info.TUNIndex),
		info.TUNName,
	))
	return jobs
}

// ipv6Jobs returns the jobs that route IPv6 into the TUN described by info
// and let the TUN netstack forward it.
//
// Without ipv6 in ip-family, IPv6 is left to the system's routes. With it, the jobs
// are optional: IPv4 keeps working without them. On an IPv6-only network
// they are required instead, as TUN mode carries nothing without them. The
// jobs of
// ipv6CaptureGroup route IPv6 into the TUN: a failed one skips the later
// ones, so the route that starts capture is never added without the rule
// that keeps main's specific routes ahead of it. The jobs of
// ipv6EgressGroup let the TUN netstack forward IPv6, which turns sw on last;
// when one fails, sw stays off and the netstack refuses the IPv6 that is
// captured, so applications fall back to IPv4.
//
// The egress jobs give the TUN a unique local address of its own, and add a
// rule before the capture rule for each prefix of the IPv6 egress interface
// that looks up main in full, for the same reverse-path lookups as the IPv4
// from rule. Without such prefixes, or with them unavailable, info holds
// none, and only the capture jobs are built.
//
// The from rules sit below the main lookup rule, so they are evaluated
// before it, unlike the IPv4 one. Both look up main, so the order changes
// nothing but leaves no hole below the capture rule: the rules go in
// descending pref order, so a run that crashes or whose egress fails
// partway leaves its rules at consecutive prefs, which the leftover search
// ties to the anchor (see linkedRules).
func ipv6Jobs(
	info *tunNetworkInfoLinux,
	sw *ipv6Switch,
	logger zerolog.Logger,
) []NetworkJob {
	var jobs []NetworkJob
	optional := func(job NetworkJob, group string) {
		job.Optional, job.Group = true, group
		jobs = append(jobs, job)
	}
	table := info.CaptureTableID

	var anchorAdded, mainAdded bool
	anchor := ruleJob(
		"add IPv6 capture rule for unmarked traffic",
		captureRule(netutil.FamilyV6, info.IPv6CaptureRulePref, table),
	)
	anchor.Apply = recordAction{add: anchor.Apply, ok: &anchorAdded}
	optional(anchor, ipv6CaptureGroup)
	mainLookup := ruleJob(
		"add IPv6 rule for the main table without its default route",
		mainLookupRule(netutil.FamilyV6, info.IPv6MainRulePref),
	)
	mainLookup.Apply = recordAction{add: mainLookup.Apply, ok: &mainAdded}
	optional(mainLookup, ipv6CaptureGroup)

	if len(info.IPv6FromPrefixes) > 0 {
		// The egress jobs go only with both capture rules: without them,
		// the switch would forward IPv6 that is never routed into the TUN,
		// and a crash could leave from rules that no anchor ties to.
		optional(NetworkJob{
			Description: "check that the IPv6 capture rules were added",
			Apply: requireAction{
				oks:  []*bool{&anchorAdded, &mainAdded},
				what: "the IPv6 capture rules",
			},
		}, ipv6EgressGroup)
		ula := netif.Address{
			Index:        info.TUNIndex,
			Local:        tunULA.Addr(),
			PrefixLength: tunULA.Bits(),
		}
		optional(NetworkJob{
			Description: "add the TUN interface's IPv6 unique local address",
			Apply:       addressAction{add: true, addr: ula, dev: info.TUNName},
			Reset:       addressAction{add: false, addr: ula, dev: info.TUNName},
		}, ipv6EgressGroup)
		for i := len(info.IPv6FromPrefixes) - 1; i >= 0; i-- {
			prefix := info.IPv6FromPrefixes[i]
			optional(ruleJob(
				fmt.Sprintf("add IPv6 rule for traffic from %s", prefix),
				fromRule6(info.IPv6FromRulePrefs[i], prefix),
			), ipv6EgressGroup)
		}
		jobs = append(jobs, ipv6ForwardJob(sw))
	}

	// Capture starts with this route, so it goes last, after the switch.
	capture := routeJob(
		fmt.Sprintf("add IPv6 route %s to capture table", ipv6.GlobalUnicast),
		captureRoute(netutil.FamilyV6, table, info.TUNIndex),
		info.TUNName,
	)
	capture.Apply = ipv6CaptureStartAction{add: capture.Apply, sw: sw, logger: logger}
	optional(capture, ipv6CaptureGroup)

	// The NAT64 routes come after the capture route and require its group
	// without joining it: a failed capture job skips them all, while a
	// failed NAT64 route skips nothing.
	for _, prefix := range info.NAT64Prefixes {
		job := routeJob(
			fmt.Sprintf("add IPv6 route %s to capture table", prefix),
			nat64CaptureRoute(table, info.TUNIndex, prefix),
			info.TUNName,
		)
		job.Optional, job.RequiresGroup = true, ipv6CaptureGroup
		jobs = append(jobs, job)
	}
	if info.IPv6Only {
		return requireJobs(jobs)
	}
	return jobs
}

// recordAction runs add and records in ok whether it succeeded, for a
// requireAction.
type recordAction struct {
	add NetworkAction
	ok  *bool
}

func (a recordAction) Run() error {
	err := a.add.Run()
	*a.ok = err == nil
	return err
}

func (a recordAction) String() string {
	return a.add.String()
}

// requireAction fails unless every recordAction of oks has succeeded. It
// changes nothing; as the first job of a group, it skips the group when
// what it requires, described by what, is missing.
type requireAction struct {
	oks  []*bool
	what string
}

func (a requireAction) Run() error {
	for _, ok := range a.oks {
		if !*ok {
			return fmt.Errorf("%s were not added", a.what)
		}
	}
	return nil
}

func (a requireAction) String() string {
	return "require " + a.what
}

// addrGenModeNoneAction stops the kernel from making IPv6 addresses on the
// link with index, named dev.
type addrGenModeNoneAction struct {
	index int
	dev   string
}

func (a addrGenModeNoneAction) Run() error {
	return netif.SetIPv6AddressGenerationNone(a.index)
}

func (a addrGenModeNoneAction) String() string {
	return fmt.Sprintf("ip link set dev %s addrgenmode none", a.dev)
}

// ruleJob returns the job that adds r and deletes it on reset.
func ruleJob(description string, r tables.Rule) NetworkJob {
	return NetworkJob{
		Description: description,
		Apply:       ruleAction{add: true, rule: r},
		Reset:       ruleAction{add: false, rule: r},
	}
}

// routeJob returns the job that adds e, whose output link is named dev,
// and deletes it on reset.
func routeJob(description string, e tables.RouteEntry, dev string) NetworkJob {
	return NetworkJob{
		Description: description,
		Apply:       routeAction{add: true, entry: e, dev: dev},
		Reset:       routeAction{add: false, entry: e, dev: dev},
	}
}

// TUNName is the name the TUN device is created with on Linux.
const TUNName = linuxTUNName

// TUN is the network configuration of the TUN mode on Linux. It builds
// the jobs that route traffic into the TUN interface of dev.
type TUN struct {
	logger  zerolog.Logger
	dev     TUNDevice
	egress4 *route.Egress
	// egress6 is nil when IPv6 is off.
	egress6 *route.Egress
	// nat64 are the NAT64 prefixes that IPv6 capture routes into the TUN.
	nat64 []netip.Prefix
	ipv6  ipv6Switch
}

// NewTUN returns the TUN network config for TUN mode on Linux, for the TUN
// server dev, with the IPv4 and IPv6 egresses. fibID is ignored on Linux
// (FreeBSD-specific). egress6 is nil when IPv6 is off; IPv6 is routed into
// the TUN only when it is not. nat64Prefixes are the NAT64 prefixes of the
// network that the IPv6 capture routes into the TUN besides 2000::/3.
func NewTUN(
	logger zerolog.Logger,
	dev TUNDevice,
	egress4, egress6 *route.Egress,
	nat64Prefixes []netip.Prefix,
	fibID int,
) (*TUN, error) {
	return &TUN{
		logger:  logger,
		dev:     dev,
		egress4: egress4,
		egress6: egress6,
		nat64:   nat64Prefixes,
		ipv6:    ipv6Switch{dev: dev},
	}, nil
}

// EgressBinder pins the connections that TUN mode dials to the physical
// egress of their family, so they do not loop back into the TUN.
type EgressBinder struct {
	egress4 *route.Egress
	// egress6 is nil when IPv6 is off.
	egress6 *route.Egress
}

// NewEgressBinder returns the EgressBinder for the IPv4 and IPv6 egresses.
// fibID is ignored on Linux (FreeBSD-specific).
func NewEgressBinder(egress4, egress6 *route.Egress, fibID int) *EgressBinder {
	return &EgressBinder{egress4: egress4, egress6: egress6}
}

// EgressControl returns the socket control that binds a socket to the
// physical interface of rt with SO_BINDTODEVICE and marks it with
// egressFwmark through SO_MARK, as TUN mode needs: its capture rule would
// otherwise carry the traffic into the TUN, and any mark lets the socket
// pass that rule. Both options are socket-level, so the control is the
// same for IPv4 and IPv6 sockets. fibID is not used on Linux. It returns nil when
// rt has no interface. BindDialer pins the dialed connections with it, and
// TUN mode pins the raw sockets of fake packets with it too, so the two
// cannot diverge.
func EgressControl(
	rt *route.Egress,
	fibID int,
) func(network, address string, c syscall.RawConn) error {
	if rt == nil || rt.Iface.Name == "" {
		return nil
	}
	name := rt.Iface.Name
	return func(_, _ string, c syscall.RawConn) error {
		var bindErr, markErr error
		err := c.Control(func(fd uintptr) {
			bindErr = syscall.SetsockoptString(
				int(fd),
				syscall.SOL_SOCKET,
				syscall.SO_BINDTODEVICE,
				name,
			)
			if bindErr != nil {
				return
			}
			markErr = syscall.SetsockoptInt(
				int(fd),
				syscall.SOL_SOCKET,
				syscall.SO_MARK,
				egressFwmark,
			)
		})
		if err != nil {
			return fmt.Errorf("failed to control socket: %w", err)
		}
		if bindErr != nil {
			return fmt.Errorf("failed to set SO_BINDTODEVICE: %w", bindErr)
		}
		if markErr != nil {
			return fmt.Errorf("failed to set SO_MARK: %w", markErr)
		}
		return nil
	}
}

// BindDialer pins dialer, which dials targetIP over network, to the egress
// of targetIP's family with EgressControl. It fails when that family has
// no egress.
func (b *EgressBinder) BindDialer(
	dialer *net.Dialer,
	network string,
	targetIP net.IP,
) error {
	rt, err := egressFor(b.egress4, b.egress6, targetIP)
	if err != nil {
		return err
	}
	return bindEgress(dialer, network, targetIP, rt, EgressControl(rt, 0))
}

// ipv6Disabled reports whether the disable_ipv6 sysctl file at path reads 1.
// An unreadable file reports false, which leaves the decision to the route
// job, as it is optional.
func ipv6Disabled(path string) bool {
	b, err := os.ReadFile(path)
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

// findAvailableTableID returns a capture table ID that holds no IPv4 or
// IPv6 route and that no rule refers to.
func findAvailableTableID() (uint32, error) {
	nl := systemNetlink{}
	var rules []tables.Rule
	var routes []tables.RouteEntry
	for _, fam := range captureFamilies {
		famRules, err := nl.Rules(fam)
		if err != nil {
			return 0, err
		}
		famRoutes, err := nl.Routes(fam)
		if err != nil {
			return 0, err
		}
		rules = append(rules, famRules...)
		routes = append(routes, famRoutes...)
	}
	return freeCaptureTable(rules, routes)
}

// getInterfaceIP returns the first IPv4 address of the interface named
// ifaceName.
func getInterfaceIP(ifaceName string) (netip.Addr, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return netip.Addr{}, err
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return netip.Addr{}, err
	}
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if ip, ok := netip.AddrFromSlice(ipnet.IP.To4()); ok {
			return ip, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("IP not found for interface %s", ifaceName)
}
