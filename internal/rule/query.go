package rule

// matchType identifies whether a query targets a domain or an IP address.
type matchType int

const (
	matchTypeDomain matchType = iota
	matchTypeAddr
)

// query is a lookup key passed to RuleSet.search.
type query struct {
	Type  matchType
	Value string
}
