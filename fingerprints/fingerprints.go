// Package fingerprints holds known subdomain-takeover signatures: a service, the
// CNAME suffixes that point at it, and the HTTP body fragment shown when the backing
// resource is unclaimed. Only a subset of the public fingerprint list is included.
package fingerprints

import "strings"

// Fingerprint describes one takeover-able service.
type Fingerprint struct {
	Service     string
	CNAMEs      []string // CNAME suffixes that indicate this service
	Fingerprint string   // body text shown when the resource is unclaimed
	Vulnerable  bool     // whether a matching fingerprint is known to be claimable
}

// All is the built-in fingerprint set.
var All = []Fingerprint{
	{"GitHub Pages", []string{".github.io"}, "There isn't a GitHub Pages site here.", true},
	{"Amazon S3", []string{".s3.amazonaws.com", ".s3-website"}, "The specified bucket does not exist", true},
	{"Heroku", []string{".herokuapp.com"}, "No such app", true},
	{"Shopify", []string{".myshopify.com"}, "Sorry, this shop is currently unavailable", true},
	{"Fastly", []string{".fastly.net"}, "Fastly error: unknown domain", true},
	{"Surge.sh", []string{".surge.sh"}, "project not found", true},
	{"Bitbucket", []string{".bitbucket.io"}, "Repository not found", true},
	{"Ghost", []string{".ghost.io"}, "The thing you were looking for is no longer here", true},
	{"Pantheon", []string{".pantheonsite.io"}, "The gods are wise, but do not know of the site", true},
	{"Tumblr", []string{".domains.tumblr.com"}, "Whatever you were looking for doesn't currently exist", true},
	{"Zendesk", []string{".zendesk.com"}, "Help Center Closed", false},
	{"Readthedocs", []string{".readthedocs.io"}, "unknown to Read the Docs", true},
	{"Cargo", []string{".cargocollective.com"}, "404 Not Found", true},
	{"Webflow", []string{".proxy.webflow.com", ".website.webflow.com"}, "The page you are looking for doesn't exist or has been moved", true},
	{"Help Scout", []string{".helpscoutdocs.com"}, "No settings were found for this company", true},
	{"Unbounce", []string{".unbounce.com"}, "The requested URL was not found on this server", false},
	{"Netlify", []string{".netlify.app", ".netlify.com"}, "Not found - Request ID", false},
	{"AWS Elastic Beanstalk", []string{".elasticbeanstalk.com"}, "", true},
	{"Azure", []string{".azurewebsites.net", ".cloudapp.net", ".trafficmanager.net"}, "", true},
}

// MatchCNAME returns the fingerprint whose CNAME suffix matches, if any.
func MatchCNAME(cname string) (Fingerprint, bool) {
	cname = strings.ToLower(strings.TrimSuffix(cname, "."))
	for _, fp := range All {
		for _, suffix := range fp.CNAMEs {
			if strings.Contains(cname, suffix) {
				return fp, true
			}
		}
	}
	return Fingerprint{}, false
}

// BodyMatches reports whether the "unclaimed" fingerprint text appears in body.
func (fp Fingerprint) BodyMatches(body string) bool {
	if fp.Fingerprint == "" {
		return false
	}
	return strings.Contains(strings.ToLower(body), strings.ToLower(fp.Fingerprint))
}
