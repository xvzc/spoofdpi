// Package rule finds the rules that match a destination. A Set holds the
// rules of one kind, indexes their domain patterns and CIDR prefixes in
// tries, and returns every rule that matches a destination, from the least
// specific to the most specific. It does not apply the rules to settings;
// that is proxy.Policy.
package rule
