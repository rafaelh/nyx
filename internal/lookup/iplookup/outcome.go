package iplookup

import (
	"fmt"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/knowledge/addrkind"
	"github.com/rafaelh/nyx/internal/lookup/batch"
)

// InputResult records validation/resolution before address-source lookups.
type InputResult struct {
	// Input preserves the trimmed original argument.
	Input string
	// Err identifies invalid input, an unresolved name, or a transient resolver
	// network/timeout failure. Nil means the input produced addresses.
	Err *clierr.Error
	// Addresses are the canonical addresses the input gave, in order. Nil when Err is set.
	Addresses []string
}

// AddressResult is how one address's lookup ended.
type AddressResult struct {
	Record Record
	// Asked lists applicable selected sources, adding probe only for contacted active
	// addresses. It omits inapplicable HackerTarget requests, such as IPv6 or shared
	// hosting. Failed asked sources appear in the record. Non-public addresses count as
	// successful independently of Asked.
	Asked []Source
	// Answered indicates a selected local-only field produced a value, preserving a record
	// even if every network source failed.
	Answered bool
}

// verdict is how an address ended.
type verdict struct {
	failing []Failure // the failures that count: not a quota failure, nor a ThreatFox one set aside
	none    bool      // without any answered source, no record can be returned
}

// judge treats non-public addresses as successful and ignores quota failures for success and
// retry decisions. A ThreatFox failure that is not the relay's is set aside the same way, unless
// nothing else selected answered for the address, neither another source nor a local list:
// ThreatFox is an addition to a record, not something the address fails for, but asking for it
// alone and not getting it is a failure. Other unanswered sources fail the address; if none
// answered, no record is returned.
func judge(r AddressResult) verdict {
	if r.Record.Kind != addrkind.Public {
		return verdict{}
	}
	var v verdict
	var unanswered []Source // the sources that failed, quota failures included
	var aside []Failure     // the ThreatFox failures that count only when nothing else answered
	for _, f := range r.Record.Failures {
		unanswered = append(unanswered, f.Source)
		switch {
		case f.Quota:
		case f.Source == SourceThreatFox && f.relayErr == nil:
			aside = append(aside, f)
		default:
			v.failing = append(v.failing, f)
		}
	}
	answered := func(s Source) bool { return !slices.Contains(unanswered, s) }
	if !r.Answered && !slices.ContainsFunc(r.Asked, func(s Source) bool { return s != SourceThreatFox && answered(s) }) {
		v.failing = append(v.failing, aside...)
	}
	if len(v.failing) == 0 {
		return v
	}
	slices.SortStableFunc(v.failing, func(a, b Failure) int { return sourceRank(a.Source) - sourceRank(b.Source) })
	// A relay that stopped the call failed the address however a local list answered.
	relayDown := slices.ContainsFunc(v.failing, func(f Failure) bool { return f.relayErr != nil })
	v.none = (!r.Answered || relayDown) && !slices.ContainsFunc(r.Asked, answered)
	return v
}

// err combines source messages using the first failed source's code, and is transient if any
// failure is. A failure caused by the relay is the whole message when there is one.
func (v verdict) err() *clierr.Error {
	// A relay that stopped the call is the reason, said once however many sources it stopped.
	if i := slices.IndexFunc(v.failing, func(f Failure) bool { return f.relayErr != nil }); i >= 0 {
		e := *v.failing[i].relayErr // a copy: the caller adds the inputs it failed
		return &e
	}
	e := &clierr.Error{Code: v.failing[0].Code}
	msgs := make([]string, len(v.failing))
	for i, f := range v.failing {
		msgs[i] = fmt.Sprintf("%s: %s", f.Source, f.Message)
		e.Transient = e.Transient || f.Transient
	}
	e.Message = strings.Join(msgs, "; ")
	return e
}

// ErrorInput preserves failed original inputs and, for failed address lookups, the resolved
// address.
type ErrorInput struct {
	Input   []string `json:"input"`
	Address string   `json:"address,omitempty"`
}

// Outcome combines input and address results in order. It keeps records with partial source
// data and emits one error per failed input or distinct address. Addresses with no answered
// source have no record. Quota failures are ignored for batch status.
//
// internal/lookup/batch chooses a shared error code when no records return and all failures agree;
// otherwise it uses PARTIAL. Address errors take the first failed source in record order. Retry
// hints use retryable addresses and unresolved hostnames. Error inputs preserve the user's
// original arguments once each; meta.errors identifies individual addresses. Counts may include
// both addresses and failed inputs.
func Outcome(inputs []InputResult, addrs []AddressResult, command func(retry []string) string) ([]Record, []*clierr.Error, *clierr.Error) {
	verdicts := make(map[string]verdict, len(addrs))
	var records []Record
	for _, a := range addrs {
		v := judge(a)
		verdicts[a.Record.Address] = v
		if !v.none {
			records = append(records, a.Record)
		}
	}
	// The inputs that gave each address, in the order given.
	givenBy := map[string][]string{}
	for _, in := range inputs {
		for _, a := range in.Addresses {
			if !slices.Contains(givenBy[a], in.Input) {
				givenBy[a] = append(givenBy[a], in.Input)
			}
		}
	}
	var failures []batch.Failure
	total := len(addrs)
	reported := map[string]bool{}
	failAddress := func(a string) {
		if v := verdicts[a]; len(v.failing) > 0 && !reported[a] {
			reported[a] = true
			given := givenBy[a]
			if given == nil {
				given = []string{} // an address no input names lists none
			}
			failures = append(failures, batch.Failure{
				Name: a, Entry: ErrorInput{Input: given, Address: a}, Given: given, Retry: a, Err: v.err(),
			})
		}
	}
	for _, in := range inputs {
		if in.Err != nil {
			total++
			failures = append(failures, batch.Failure{Name: in.Input, Entry: ErrorInput{Input: []string{in.Input}}, Retry: in.Input, Err: in.Err})
			continue
		}
		for _, a := range in.Addresses {
			failAddress(a)
		}
	}
	for _, a := range addrs { // an address no input names, which a caller should not give
		failAddress(a.Record.Address)
	}
	metaErrs, err := batch.Outcome(batch.Config{Noun: "inputs", Key: "input", Command: command},
		total, len(records), failures)
	return records, metaErrs, err
}
