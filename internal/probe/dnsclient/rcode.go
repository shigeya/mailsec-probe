package dnsclient

import (
	"errors"
	"fmt"

	"github.com/miekg/dns"
)

// ErrResponseCode is wrapped by the error of a lookup that was answered
// with a response code other than NOERROR and NXDOMAIN (SERVFAIL,
// REFUSED, …). Such an answer does not say whether the records exist, so
// a probe must report it as unknown and not as absent.
var ErrResponseCode = errors.New("dnsclient: DNS server failure")

// checkRCode returns nil for NOERROR and NXDOMAIN, the two codes that
// answer the question, and an error wrapping [ErrResponseCode] otherwise.
func checkRCode(rcode int, name string, qtype uint16) error {
	if rcode == dns.RcodeSuccess || rcode == dns.RcodeNameError {
		return nil
	}
	code, ok := dns.RcodeToString[rcode]
	if !ok {
		code = fmt.Sprintf("RCODE %d", rcode)
	}
	return fmt.Errorf("%w: %s for %s %s", ErrResponseCode, code, name, dns.Type(qtype))
}
