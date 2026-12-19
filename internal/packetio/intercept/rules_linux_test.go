package intercept

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/testutil"
	"golang.org/x/sys/unix"
)

// testOptions are the Options of the ruleset tests.
var testOptions = Options{Port: 8443, QueueNum: 77, Mark: 0x30d5}

// wantRules returns the expressions of the output and the input rules of
// testOptions, with the loopback rules when withLoopback is set.
func wantRules(withLoopback bool) (output, input [][]expr.Any) {
	ne := binary.NativeEndian
	zero := make([]byte, 8)
	tcpPort := func(offset uint32) []expr.Any {
		return []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{6}},
			&expr.Payload{
				DestRegister: 1,
				Base:         expr.PayloadBaseTransportHeader,
				Offset:       offset,
				Len:          2,
			},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{0x20, 0xfb}},
		}
	}
	loopback := func(key expr.MetaKey) []expr.Any {
		return []expr.Any{
			&expr.Meta{Key: key, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ne.AppendUint16(nil, 772)},
			&expr.Verdict{Kind: expr.VerdictReturn},
		}
	}
	queue := &expr.Queue{Num: 77, Total: 1, Flag: expr.QueueFlagBypass}

	output = [][]expr.Any{{
		&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ne.AppendUint32(nil, 0x30d5)},
		&expr.Verdict{Kind: expr.VerdictReturn},
	}}
	if withLoopback {
		output = append(output, loopback(expr.MetaKeyOIFTYPE))
	}
	output = append(output, append(tcpPort(2),
		&expr.Ct{Register: 1, Key: expr.CtKeyPKTS, Direction: 0, OptDirection: true},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: zero},
		&expr.Ct{Register: 1, Key: expr.CtKeyPKTS, Direction: 1, OptDirection: true},
		&expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            8,
			Mask:           ne.AppendUint64(nil, 0xfffffffffffffffe),
			Xor:            zero,
		},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: zero},
		queue,
	))

	if withLoopback {
		input = append(input, loopback(expr.MetaKeyIIFTYPE))
	}
	input = append(input, append(tcpPort(0),
		&expr.Payload{
			DestRegister: 1,
			Base:         expr.PayloadBaseTransportHeader,
			Offset:       13,
			Len:          1,
		},
		&expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            1,
			Mask:           []byte{0x12},
			Xor:            []byte{0},
		},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{0x12}},
		queue,
	))
	return output, input
}

// chainExprs returns the expressions of the rules of rs in chain c.
func chainExprs(rs ruleset, c *nftables.Chain) [][]expr.Any {
	var exprs [][]expr.Any
	for _, r := range rs.rules {
		if r.Chain == c {
			exprs = append(exprs, r.Exprs)
		}
	}
	return exprs
}

func TestBuildRuleset(t *testing.T) {
	tcs := []struct {
		name         string
		loopback     bool
		withLoopback bool
	}{
		{name: "loopback traffic left alone", withLoopback: true},
		{name: "loopback traffic intercepted", loopback: true},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			opts := testOptions
			opts.Loopback = tc.loopback
			rs := buildRuleset(opts)

			assert.Equal(t, &nftables.Table{
				Name:   "spoofdpi",
				Family: nftables.TableFamilyINet,
				Flags:  nftables.TableFlagOwner,
			}, rs.table)
			for _, c := range []struct {
				chain *nftables.Chain
				name  string
				hook  *nftables.ChainHook
			}{
				{rs.output, "output", nftables.ChainHookOutput},
				{rs.input, "input", nftables.ChainHookInput},
			} {
				assert.Equal(t, c.name, c.chain.Name)
				assert.Same(t, rs.table, c.chain.Table)
				assert.Equal(t, nftables.ChainTypeFilter, c.chain.Type)
				assert.Equal(t, *c.hook, *c.chain.Hooknum)
				assert.Equal(t, nftables.ChainPriority(-150), *c.chain.Priority)
				assert.Equal(t, nftables.ChainPolicyAccept, *c.chain.Policy)
			}
			for _, r := range rs.rules {
				assert.Same(t, rs.table, r.Table)
			}

			output, input := wantRules(tc.withLoopback)
			assert.Equal(t, output, chainExprs(rs, rs.output))
			assert.Equal(t, input, chainExprs(rs, rs.input))
		})
	}
}

// nftMsgType returns the netlink header type of the nftables message msg.
func nftMsgType(msg int) netlink.HeaderType {
	return netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | msg)
}

// nftAttrs decodes the attributes of the nftables message data, after its
// nfgenmsg header.
func nftAttrs(t *testing.T, data []byte) map[uint16][]byte {
	t.Helper()
	ad, err := netlink.NewAttributeDecoder(data[4:])
	require.NoError(t, err)
	attrs := map[uint16][]byte{}
	for ad.Next() {
		attrs[ad.Type()] = ad.Bytes()
	}
	require.NoError(t, ad.Err())
	return attrs
}

// fakeKernel answers an nftables connection in place of the kernel: it
// records the nftables messages of each batch, answers a table query with
// the table it got, keeping only keptFlags of its flags, and a rule dump
// with the rules it got for that chain. It fails each batch with
// batchErr; the table then exists only if it existed before.
type fakeKernel struct {
	t            *testing.T
	sent         []netlink.Message
	keptFlags    nftables.TableFlags
	batchErr     error
	tableExisted bool
}

func (k *fakeKernel) dial() nftables.ConnOption {
	return nftables.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
		var replies []netlink.Message
		batch := false
		for _, m := range req {
			switch m.Header.Type {
			case netlink.HeaderType(unix.NFNL_MSG_BATCH_BEGIN):
				batch = true
			case nftMsgType(unix.NFT_MSG_GETTABLE):
				if k.batchErr != nil && !k.tableExisted {
					return nil, unix.ENOENT
				}
				replies = append(replies, k.table(m))
			case nftMsgType(unix.NFT_MSG_GETRULE):
				replies = append(replies, k.rules(m)...)
			default:
				if m.Header.Type>>8 == unix.NFNL_SUBSYS_NFTABLES {
					k.sent = append(k.sent, m)
				}
			}
		}
		if batch && k.batchErr != nil {
			return nil, k.batchErr
		}
		return replies, nil
	})
}

// table answers the table query req with the last table added.
func (k *fakeKernel) table(req netlink.Message) netlink.Message {
	var added netlink.Message
	for _, m := range k.sent {
		if m.Header.Type == nftMsgType(unix.NFT_MSG_NEWTABLE) {
			added = m
		}
	}
	require.NotNil(k.t, added.Data, "a table query before the table was added")
	attrs := nftAttrs(k.t, added.Data)
	flags := nftables.TableFlags(binary.BigEndian.Uint32(attrs[unix.NFTA_TABLE_FLAGS]))
	data, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: unix.NFTA_TABLE_NAME, Data: attrs[unix.NFTA_TABLE_NAME]},
		{
			Type: unix.NFTA_TABLE_FLAGS,
			Data: binary.BigEndian.AppendUint32(nil, uint32(flags&k.keptFlags)),
		},
	})
	require.NoError(k.t, err)
	return netlink.Message{
		Header: netlink.Header{
			Type:     added.Header.Type,
			Sequence: req.Header.Sequence,
			PID:      req.Header.PID,
		},
		Data: append(append([]byte{}, added.Data[:4]...), data...),
	}
}

// rules answers the rule dump req with the rules added to its chain.
func (k *fakeKernel) rules(req netlink.Message) []netlink.Message {
	chain := nftAttrs(k.t, req.Data)[unix.NFTA_RULE_CHAIN]
	var replies []netlink.Message
	for _, m := range k.sent {
		if m.Header.Type != nftMsgType(unix.NFT_MSG_NEWRULE) ||
			string(nftAttrs(k.t, m.Data)[unix.NFTA_RULE_CHAIN]) != string(chain) {
			continue
		}
		replies = append(replies, netlink.Message{
			Header: netlink.Header{
				Type:     m.Header.Type,
				Sequence: req.Header.Sequence,
				PID:      req.Header.PID,
			},
			Data: m.Data,
		})
	}
	return replies
}

// sentTypes returns the header types of the messages k got.
func (k *fakeKernel) sentTypes() []netlink.HeaderType {
	var types []netlink.HeaderType
	for _, m := range k.sent {
		types = append(types, m.Header.Type)
	}
	return types
}

func TestInstallRules(t *testing.T) {
	newTable := nftMsgType(unix.NFT_MSG_NEWTABLE)
	newChain := nftMsgType(unix.NFT_MSG_NEWCHAIN)
	newRule := nftMsgType(unix.NFT_MSG_NEWRULE)
	delTable := nftMsgType(unix.NFT_MSG_DELTABLE)

	t.Run("installs the ruleset with the owner flag", func(t *testing.T) {
		k := &fakeKernel{t: t, keptFlags: nftables.TableFlagOwner}
		rs := buildRuleset(testOptions)
		r, err := installRules(rs, true, k.dial())
		require.NoError(t, err)

		assert.Equal(t, []netlink.HeaderType{
			newTable, newChain, newChain, newRule, newRule, newRule, newRule, newRule,
		}, k.sentTypes())
		table := nftAttrs(t, k.sent[0].Data)
		assert.Equal(t, []byte("spoofdpi\x00"), table[unix.NFTA_TABLE_NAME])
		assert.Equal(t, []byte{0, 0, 0, 2}, table[unix.NFTA_TABLE_FLAGS], "owner")
		assert.Contains(t, table, uint16(7), "NFTA_TABLE_OWNER")

		output, input := wantRules(true)
		for _, c := range []struct {
			chain *nftables.Chain
			want  [][]expr.Any
		}{
			{rs.output, output},
			{rs.input, input},
		} {
			rules, err := r.conn.GetRules(rs.table, c.chain)
			require.NoError(t, err)
			assert.Equal(t, c.want, ruleExprs(rules),
				"the %s rules after a round trip", c.chain.Name)
		}

		require.NoError(t, r.remove())
		assert.Equal(t, delTable, k.sent[len(k.sent)-1].Header.Type)
	})

	t.Run("the owner flag rejected", func(t *testing.T) {
		tcs := []struct {
			name         string
			tableExisted bool
			wantMsg      string
		}{
			{name: "by a kernel without it", wantMsg: "needs Linux 5.12"},
			{
				name:         "for a table that is not owned",
				tableExisted: true,
				wantMsg:      `delete it with "nft delete table inet spoofdpi"`,
			},
		}
		for _, tc := range tcs {
			t.Run(tc.name, func(t *testing.T) {
				for _, errno := range []error{unix.EOPNOTSUPP, unix.EINVAL} {
					k := &fakeKernel{t: t, batchErr: errno, tableExisted: tc.tableExisted}
					_, err := installRules(buildRuleset(testOptions), true, k.dial())
					require.Error(t, err)
					assert.ErrorIs(t, err, errno)
					assert.Equal(t, !tc.tableExisted, errors.Is(err, ErrUnsupported))
					assert.ErrorContains(t, err, tc.wantMsg)
				}
			})
		}
	})

	t.Run("a kernel that drops the owner flag", func(t *testing.T) {
		k := &fakeKernel{t: t}
		_, err := installRules(buildRuleset(testOptions), true, k.dial())
		require.ErrorIs(t, err, ErrUnsupported)
		assert.Equal(t, delTable, k.sent[len(k.sent)-1].Header.Type,
			"the table is deleted, as closing would not delete it")
	})

	t.Run("permission denied", func(t *testing.T) {
		tcs := []struct {
			name string
			root bool
			want error
		}{
			{name: "not root", want: ErrNeedsRoot},
			{name: "root, with the table of another process", root: true, want: ErrBusy},
		}
		for _, tc := range tcs {
			t.Run(tc.name, func(t *testing.T) {
				k := &fakeKernel{t: t, batchErr: unix.EPERM}
				_, err := installRules(buildRuleset(testOptions), tc.root, k.dial())
				assert.ErrorIs(t, err, tc.want)
				assert.ErrorIs(t, err, unix.EPERM)
			})
		}
	})
}

func TestInstallRules_Bypass_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)

	port := listenLoopback(t, echo)
	opts := Options{Port: port, QueueNum: DefaultQueueNum, Mark: testMark, Loopback: true}
	r, err := installRules(buildRuleset(opts), true)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, r.remove()) })

	c := dialLoopback(t, port, nil)
	_, err = c.Write([]byte("x"))
	require.NoError(t, err)
	readFull(t, c, "x")
}

// nftRuleset is the ruleset of DefaultPort, DefaultQueueNum and testMark
// in nft syntax, in table %s. The table is dormant, so that its chains see
// no packets even if a failed run leaves it behind; a dormant table holds
// its rules as any other does.
const nftRuleset = `table inet %s {
	flags dormant;
	chain output {
		type filter hook output priority mangle; policy accept;
		meta mark 0x000030d5 return
		meta oiftype loopback return
		meta l4proto tcp tcp dport 443 ct original packets != 0 ct reply packets & 0xfffffffffffffffe == 0 queue num 12501 bypass
	}
	chain input {
		type filter hook input priority mangle; policy accept;
		meta iiftype loopback return
		meta l4proto tcp tcp sport 443 tcp flags & (syn|ack) == syn|ack queue num 12501 bypass
	}
}
`

// TestBuildRuleset_MatchesNft_RequireRoot installs the ruleset and the
// same rules written in nft syntax, and compares the expressions the
// kernel holds for each.
func TestBuildRuleset_MatchesNft_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	nft, err := exec.LookPath("nft")
	if err != nil {
		t.Skip("nft is not installed")
	}

	const nftTable = "spoofdpi_nft_check"
	cmd := exec.Command(nft, "-f", "-")
	cmd.Stdin = strings.NewReader(fmt.Sprintf(nftRuleset, nftTable))
	out, err := cmd.CombinedOutput()
	if err != nil && bytes.Contains(out, []byte("syntax error")) {
		t.Skipf("needs an nft that accepts table flags (nftables 0.9.7 or later): %s",
			out)
	}
	require.NoError(t, err, "nft: %s", out)
	t.Cleanup(func() { _ = exec.Command(nft, "delete", "table", "inet", nftTable).Run() })

	rs := buildRuleset(
		Options{Port: DefaultPort, QueueNum: DefaultQueueNum, Mark: testMark},
	)
	r, err := installRules(rs, true)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, r.remove()) })

	theirs := &nftables.Table{Name: nftTable, Family: nftables.TableFamilyINet}
	for _, chain := range []*nftables.Chain{rs.output, rs.input} {
		ours, err := r.conn.GetRules(rs.table, chain)
		require.NoError(t, err)
		want, err := r.conn.GetRules(
			theirs,
			&nftables.Chain{Name: chain.Name, Table: theirs},
		)
		require.NoError(t, err)
		assert.Equal(t, ruleExprs(want), ruleExprs(ours), "chain %s", chain.Name)
	}
}

// ruleExprs returns the expressions of each of rules.
func ruleExprs(rules []*nftables.Rule) [][]expr.Any {
	var exprs [][]expr.Any
	for _, r := range rules {
		exprs = append(exprs, r.Exprs)
	}
	return exprs
}
