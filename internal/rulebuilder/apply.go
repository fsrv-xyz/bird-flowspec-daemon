package rulebuilder

import (
	"github.com/google/nftables"

	"bird-flowspec-daemon/internal/metrics"
)

// ApplyRules replaces the chain's rules in one transaction.
func ApplyRules(nft *nftables.Conn, table *nftables.Table, chain *nftables.Chain, rules []*nftables.Rule, enableCounter bool) error {
	if enableCounter {
		// A reload of the ruleset drops the counters the rules refer to.
		metrics.AddNamedCounters(nft, table)
	}
	nft.FlushChain(chain)
	for _, rule := range rules {
		nft.AddRule(rule)
	}
	return nft.Flush()
}
