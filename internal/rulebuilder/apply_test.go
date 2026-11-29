//go:build linux

package rulebuilder_test

import (
	"runtime"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"bird-flowspec-daemon/internal/metrics"
	"bird-flowspec-daemon/internal/rulebuilder"
)

// Runs the rest of the test in a network namespace of its own, so the host's ruleset stays untouched.
func enterNetNS(t *testing.T) {
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skipf("no network namespace: %v (run as root or under unshare -Urn)", err)
	}
}

func TestApplyRulesAfterReload(t *testing.T) {
	enterNetNS(t)
	nft, err := nftables.New()
	require.NoError(t, err)

	table := nft.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: "filter"})
	chain := nft.AddChain(&nftables.Chain{Name: "flowspec", Table: table})
	metrics.AddNamedCounters(nft, table)
	require.NoError(t, nft.Flush())

	// A reload of nftables.service: its ruleset brings the table and chain back, not the counters.
	nft.DelTable(table)
	nft.AddTable(table)
	nft.AddChain(chain)
	require.NoError(t, nft.Flush())

	rule := &nftables.Rule{Table: table, Chain: chain, Exprs: []expr.Any{
		&expr.Objref{Type: int(nftables.ObjTypeCounter), Name: metrics.CounterFlowSpecHandled},
	}}
	require.NoError(t, rulebuilder.ApplyRules(nft, table, chain, []*nftables.Rule{rule}, true))
}

func TestAddNamedCountersKeepsExistingCounts(t *testing.T) {
	enterNetNS(t)
	nft, err := nftables.New()
	require.NoError(t, err)

	table := nft.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: "filter"})
	nft.AddObject(&nftables.CounterObj{Table: table, Name: metrics.CounterFlowSpecHandled, Packets: 7})
	require.NoError(t, nft.Flush())

	metrics.AddNamedCounters(nft, table)
	require.NoError(t, nft.Flush())

	obj, err := nft.GetObject(&nftables.CounterObj{Table: table, Name: metrics.CounterFlowSpecHandled})
	require.NoError(t, err)
	require.Equal(t, uint64(7), obj.(*nftables.CounterObj).Packets)
}
