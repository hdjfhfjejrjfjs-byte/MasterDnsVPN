package domainmatcher

import (
	DnsParser "masterdnsvpn-go/internal/dnsparser"
	"masterdnsvpn-go/internal/rustbridge"
)

type Action uint8

const (
	ActionFormatError Action = iota
	ActionNoData
	ActionProcess
)

type Decision struct {
	Action       Action
	Reason       string
	Question     DnsParser.Question
	RequestName  string
	BaseDomain   string
	Labels       string
	QuestionType uint16
}

type Matcher struct {
	core *rustbridge.DomainMatcherCore
}

func New(domains []string, minLabelLength int) *Matcher {
	return &Matcher{
		core: rustbridge.NewDomainMatcher(domains, minLabelLength),
	}
}

func (m *Matcher) Domains() []string {
	if m == nil || m.core == nil {
		return nil
	}
	return m.core.Domains()
}

func (m *Matcher) Match(parsed DnsParser.LitePacket) Decision {
	if !parsed.HasQuestion {
		return Decision{Action: ActionFormatError, Reason: "missing-question"}
	}
	q0 := parsed.FirstQuestion
	action, reason, reqName, baseDomain, labels := m.core.Match(true, q0.Name, q0.Type)
	if Action(action) == ActionFormatError {
		return Decision{Action: ActionFormatError, Reason: reason}
	}
	return Decision{
		Action:       Action(action),
		Reason:       reason,
		Question:     q0,
		RequestName:  reqName,
		BaseDomain:   baseDomain,
		Labels:       labels,
		QuestionType: q0.Type,
	}
}
