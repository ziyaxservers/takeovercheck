package check

import (
	"testing"

	"takeovercheck/fingerprints"
)

func TestClassifyNotMatched(t *testing.T) {
	r := classify("h.example.com", "whatever.example.net", fingerprints.Fingerprint{}, false, true, "")
	if r.Status != StatusOK {
		t.Errorf("unmatched CNAME should be OK, got %s", r.Status)
	}
}

func TestClassifyDanglingTargetIsVulnerable(t *testing.T) {
	fp := fingerprints.Fingerprint{Service: "Heroku", Fingerprint: "No such app", Vulnerable: true}
	r := classify("h.example.com", "app.herokuapp.com", fp, true, false, "")
	if r.Status != StatusVulnerable {
		t.Errorf("dangling target should be vulnerable, got %s", r.Status)
	}
}

func TestClassifyFingerprintMatchVulnerable(t *testing.T) {
	fp := fingerprints.Fingerprint{Service: "Heroku", Fingerprint: "No such app", Vulnerable: true}
	r := classify("h.example.com", "app.herokuapp.com", fp, true, true, "<h1>No such app</h1>")
	if r.Status != StatusVulnerable {
		t.Errorf("matching fingerprint + vulnerable should be vulnerable, got %s", r.Status)
	}
}

func TestClassifyFingerprintMatchNotClaimable(t *testing.T) {
	fp := fingerprints.Fingerprint{Service: "Zendesk", Fingerprint: "Help Center Closed", Vulnerable: false}
	r := classify("h.example.com", "x.zendesk.com", fp, true, true, "Help Center Closed")
	if r.Status != StatusPotential {
		t.Errorf("matching but not-claimable should be potential, got %s", r.Status)
	}
}

func TestClassifyClaimed(t *testing.T) {
	fp := fingerprints.Fingerprint{Service: "Heroku", Fingerprint: "No such app", Vulnerable: true}
	r := classify("h.example.com", "app.herokuapp.com", fp, true, true, "<h1>Welcome to my app</h1>")
	if r.Status != StatusOK {
		t.Errorf("claimed resource should be OK, got %s", r.Status)
	}
}
