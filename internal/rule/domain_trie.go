package rule

import (
	"fmt"
	"strings"
)

type domainNode[T any] struct {
	children      map[string]*domainNode[T]
	wildcardChild *domainNode[T]
	globstarChild *domainNode[T]
	value         T
	hasValue      bool
}

func newDomainNode[T any]() *domainNode[T] {
	return &domainNode[T]{children: make(map[string]*domainNode[T])}
}

// domainTrie is a trie keyed by reversed domain segments.
// It supports exact, single-wildcard (*), and globstar (**) patterns.
// SearchAll returns every match.
type domainTrie[T any] struct {
	root *domainNode[T]
}

func newDomainTrie[T any]() *domainTrie[T] {
	return &domainTrie[T]{root: newDomainNode[T]()}
}

// Add stores value at the given domain pattern, overwriting any existing value.
func (t *domainTrie[T]) Add(pattern string, value T) error {
	segments, err := splitPattern(pattern)
	if err != nil {
		return err
	}

	n := t.root
	for _, seg := range segments {
		switch seg {
		case "*":
			if n.wildcardChild == nil {
				n.wildcardChild = newDomainNode[T]()
			}
			n = n.wildcardChild
		case "**":
			if n.globstarChild == nil {
				n.globstarChild = newDomainNode[T]()
			}
			n = n.globstarChild
		default:
			if n.children[seg] == nil {
				n.children[seg] = newDomainNode[T]()
			}
			n = n.children[seg]
		}
	}

	n.value = value
	n.hasValue = true
	return nil
}

// SearchAll returns the value of every pattern that matches domain. A value
// whose pattern matches in several ways, as one with ** can, is returned once
// for each. * and ** also match the apex domain (zero trailing segments).
func (t *domainTrie[T]) SearchAll(domain string) []T {
	var values []T
	t.collect(t.root, splitDomain(domain), &values)
	return values
}

func (t *domainTrie[T]) collect(n *domainNode[T], segments []string, values *[]T) {
	if len(segments) == 0 {
		for _, end := range []*domainNode[T]{n, n.wildcardChild, n.globstarChild} {
			if end != nil && end.hasValue {
				*values = append(*values, end.value)
			}
		}
		return
	}

	if child, ok := n.children[segments[0]]; ok {
		t.collect(child, segments[1:], values)
	}
	if n.wildcardChild != nil {
		t.collect(n.wildcardChild, segments[1:], values)
	}
	if ng := n.globstarChild; ng != nil {
		// A trailing ** takes every remaining segment.
		if ng.hasValue {
			*values = append(*values, ng.value)
		}
		for i := 0; i <= len(segments); i++ {
			t.collect(ng, segments[i:], values)
		}
	}
}

func splitPattern(pattern string) ([]string, error) {
	if pattern == "" {
		return nil, fmt.Errorf("empty domain pattern")
	}
	return splitDomain(pattern), nil
}

func splitDomain(domain string) []string {
	domain = strings.TrimSuffix(domain, ".")
	if domain == "" {
		return nil
	}
	parts := strings.Split(domain, ".")
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	return parts
}
