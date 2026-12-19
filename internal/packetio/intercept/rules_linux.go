package intercept

import (
	"errors"
	"fmt"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// tableName names the nftables table of the queue rules.
const tableName = "spoofdpi"

// errOwnerUnsupported says the kernel cannot bind a table to its process.
var errOwnerUnsupported = fmt.Errorf(
	"%w: the kernel cannot bind an nftables table to its process "+
		"(needs Linux 5.12 or later)",
	ErrUnsupported,
)

// arphrdLoopback is ARPHRD_LOOPBACK, the type of a loopback interface that
// meta iiftype and oiftype load.
const arphrdLoopback = 772

// ruleset is the nftables table that feeds the queue, as Options configure
// it:
//
//	table inet spoofdpi {                       # flags owner
//	  chain output { type filter hook output priority mangle; policy accept;
//	    meta mark <Mark> return
//	    meta oiftype loopback return            # left out with Loopback
//	    meta l4proto tcp tcp dport <Port> ct original packets != 0 \
//	        ct reply packets & 0xfffffffffffffffe == 0 queue num <QueueNum> bypass
//	  }
//	  chain input { type filter hook input priority mangle; policy accept;
//	    meta iiftype loopback return            # left out with Loopback
//	    meta l4proto tcp tcp sport <Port> tcp flags & (syn|ack) == syn|ack \
//	        queue num <QueueNum> bypass
//	  }
//	}
//
// The chains run at priority mangle, after conntrack, so that the
// conntrack counters of a packet include it. The output rule queues the
// packets of a connection until the server has sent more than one packet:
// its SYN/ACK and, at most, one more. The ct packets expressions turn the
// conntrack accounting on for connections opened afterwards. A connection
// that conntrack tracked before without accounting keeps an original packet
// count of 0, so it is never queued. A connection that conntrack did not
// track before, because no rule needed conntrack yet, is picked up
// mid-stream with fresh counters, and is queued until the server has sent
// two packets after the table was installed: the handler must accept the
// packets that are not a new connection's Client Hello. The owner flag
// binds the table to the netlink socket that created it, so the kernel
// deletes it when spoofdpi exits, even when killed. bypass accepts the
// packets while no process listens on the queue.
type ruleset struct {
	table  *nftables.Table
	output *nftables.Chain
	input  *nftables.Chain
	rules  []*nftables.Rule
}

// buildRuleset returns the ruleset of opts.
func buildRuleset(opts Options) ruleset {
	table := &nftables.Table{
		Name:   tableName,
		Family: nftables.TableFamilyINet,
		Flags:  nftables.TableFlagOwner,
	}
	accept := nftables.ChainPolicyAccept
	output := &nftables.Chain{
		Name:     "output",
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityMangle,
		Policy:   &accept,
	}
	input := &nftables.Chain{
		Name:     "input",
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookInput,
		Priority: nftables.ChainPriorityMangle,
		Policy:   &accept,
	}

	rule := func(c *nftables.Chain, exprs ...[]expr.Any) *nftables.Rule {
		var all []expr.Any
		for _, e := range exprs {
			all = append(all, e...)
		}
		return &nftables.Rule{Table: table, Chain: c, Exprs: all}
	}
	ret := []expr.Any{&expr.Verdict{Kind: expr.VerdictReturn}}
	// Total is the number of queues from Num on, one; the library would set
	// 0 to 1 while marshaling the rule.
	queue := []expr.Any{
		&expr.Queue{Num: opts.QueueNum, Total: 1, Flag: expr.QueueFlagBypass},
	}

	rules := []*nftables.Rule{rule(output, matchMark(opts.Mark), ret)}
	if !opts.Loopback {
		rules = append(rules, rule(output, matchLoopback(expr.MetaKeyOIFTYPE), ret))
	}
	rules = append(rules, rule(output,
		matchTCPPort(2, opts.Port), // destination port
		matchCtOriginalSent(),
		matchCtReplyAtMostOne(),
		queue,
	))
	if !opts.Loopback {
		rules = append(rules, rule(input, matchLoopback(expr.MetaKeyIIFTYPE), ret))
	}
	rules = append(rules, rule(input,
		matchTCPPort(0, opts.Port), // source port
		matchSynAck(),
		queue,
	))

	return ruleset{table: table, output: output, input: input, rules: rules}
}

// matchMark matches the packets whose mark is exactly mark. The kernel
// loads the mark in host byte order.
func matchMark(mark uint32) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
		&expr.Cmp{
			Op:       expr.CmpOpEq,
			Register: 1,
			Data:     binaryutil.NativeEndian.PutUint32(mark),
		},
	}
}

// matchLoopback matches the packets whose interface type, which key loads,
// is loopback. The kernel loads the type as a 16-bit value in host byte
// order.
func matchLoopback(key expr.MetaKey) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: key, Register: 1},
		&expr.Cmp{
			Op:       expr.CmpOpEq,
			Register: 1,
			Data:     binaryutil.NativeEndian.PutUint16(arphrdLoopback),
		},
	}
}

// matchTCPPort matches the TCP packets whose port at offset in the TCP
// header, 0 for the source port and 2 for the destination port, is port.
func matchTCPPort(offset uint32, port uint16) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
		&expr.Payload{
			DestRegister: 1,
			Base:         expr.PayloadBaseTransportHeader,
			Offset:       offset,
			Len:          2,
		},
		&expr.Cmp{
			Op:       expr.CmpOpEq,
			Register: 1,
			Data:     binaryutil.BigEndian.PutUint16(port),
		},
	}
}

// ctDirOriginal and ctDirReply are IP_CT_DIR_ORIGINAL and IP_CT_DIR_REPLY,
// the directions of a conntrack counter.
const (
	ctDirOriginal = 0
	ctDirReply    = 1
)

// matchCtOriginalSent matches the packets of a connection that conntrack
// counted packets of in the original direction. The kernel loads the count
// as a 64-bit value in host byte order.
func matchCtOriginalSent() []expr.Any {
	return []expr.Any{
		loadCtPackets(ctDirOriginal),
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: make([]byte, 8)},
	}
}

// matchCtReplyAtMostOne matches the packets of a connection that conntrack
// counted at most one packet of in the reply direction: with its lowest bit
// masked off, the count is 0.
func matchCtReplyAtMostOne() []expr.Any {
	return []expr.Any{
		loadCtPackets(ctDirReply),
		&expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            8,
			Mask:           binaryutil.NativeEndian.PutUint64(^uint64(1)),
			Xor:            make([]byte, 8),
		},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: make([]byte, 8)},
	}
}

// loadCtPackets loads the conntrack packet count of direction dir into
// register 1.
func loadCtPackets(dir uint32) *expr.Ct {
	// Without OptDirection, the library leaves the direction out, and the
	// kernel loads the sum of both directions.
	return &expr.Ct{Register: 1, Key: expr.CtKeyPKTS, Direction: dir, OptDirection: true}
}

// matchSynAck matches the TCP packets with both SYN and ACK set.
func matchSynAck() []expr.Any {
	const synAck = 0x12
	return []expr.Any{
		&expr.Payload{
			DestRegister: 1,
			Base:         expr.PayloadBaseTransportHeader,
			Offset:       13, // flags
			Len:          1,
		},
		&expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            1,
			Mask:           []byte{synAck},
			Xor:            []byte{0},
		},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{synAck}},
	}
}

// installedRules is a ruleset installed on the lasting netlink connection
// that owns its table.
type installedRules struct {
	conn  *nftables.Conn
	table *nftables.Table
}

// installRules installs rs on a new lasting netlink connection, opened with
// connOpts besides, and checks that the kernel set the owner flag. It
// fails with ErrUnsupported, wrapped, on a kernel that rejects or ignores
// the owner flag, one older than Linux 5.12, and with ErrNeedsRoot or
// ErrBusy, wrapped, as openError says.
func installRules(
	rs ruleset,
	root bool,
	connOpts ...nftables.ConnOption,
) (*installedRules, error) {
	conn, err := nftables.New(append(connOpts, nftables.AsLasting())...)
	if err != nil {
		return nil, openError("open nftables connection", err, root)
	}
	r := &installedRules{conn: conn, table: rs.table}

	conn.AddTable(rs.table)
	conn.AddChain(rs.output)
	conn.AddChain(rs.input)
	for _, rule := range rs.rules {
		conn.AddRule(rule)
	}
	if err := conn.Flush(); err != nil {
		defer func() { _ = conn.CloseLasting() }()
		if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL) {
			return nil, ownerRejected(conn, rs.table, err)
		}
		return nil, openError("install nftables table "+tableName, err, root)
	}

	// A safeguard besides the error above: a kernel that took the batch but
	// dropped the owner flag would leave the table behind when spoofdpi is
	// killed.
	if err := r.checkOwner(); err != nil {
		// Without the owner flag, closing the connection leaves the table.
		_ = r.remove()
		return nil, err
	}
	return r, nil
}

// ownerRejected returns the error of a batch the kernel rejected with err,
// EOPNOTSUPP or EINVAL, for the owner flag of table: a table of that name
// without it already exists, which the kernel refuses to give the flag, or
// the kernel lacks the flag.
func ownerRejected(conn *nftables.Conn, table *nftables.Table, err error) error {
	if _, listErr := conn.ListTableOfFamily(table.Name, table.Family); listErr == nil {
		return fmt.Errorf(
			"install nftables table %s: a table inet %s exists that this "+
				"process does not own; delete it with "+
				"\"nft delete table inet %s\": %w",
			table.Name, table.Name, table.Name, err)
	}
	return fmt.Errorf("install nftables table %s: %w: %w",
		table.Name, errOwnerUnsupported, err)
}

// checkOwner reads the table back and fails unless the kernel set its
// owner flag.
func (r *installedRules) checkOwner() error {
	t, err := r.conn.ListTableOfFamily(r.table.Name, r.table.Family)
	if err != nil {
		return fmt.Errorf("read nftables table %s back: %w", r.table.Name, err)
	}
	if t.Flags&nftables.TableFlagOwner == 0 {
		return fmt.Errorf("read nftables table %s back: %w",
			r.table.Name, errOwnerUnsupported)
	}
	return nil
}

// remove deletes the table and closes the connection, which deletes the
// table too, through its owner flag.
func (r *installedRules) remove() error {
	r.conn.DelTable(r.table)
	err := r.conn.Flush()
	if err != nil {
		err = fmt.Errorf("delete nftables table %s: %w", r.table.Name, err)
	}
	return errors.Join(err, r.conn.CloseLasting())
}
