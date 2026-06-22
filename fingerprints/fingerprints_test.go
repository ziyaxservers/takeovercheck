package fingerprints

import "testing"

func TestMatchCNAME(t *testing.T) {
	fp, ok := MatchCNAME("myblog.github.io")
	if !ok || fp.Service != "GitHub Pages" {
		t.Fatalf("expected GitHub Pages, got %q ok=%v", fp.Service, ok)
	}

	fp, ok = MatchCNAME("bucket.s3.amazonaws.com.")
	if !ok || fp.Service != "Amazon S3" {
		t.Fatalf("expected Amazon S3 (trailing dot), got %q ok=%v", fp.Service, ok)
	}

	if _, ok := MatchCNAME("example.com"); ok {
		t.Error("example.com should not match any fingerprint")
	}
}

func TestBodyMatches(t *testing.T) {
	fp := Fingerprint{Fingerprint: "No such app"}
	if !fp.BodyMatches("<html>No Such App</html>") {
		t.Error("should match case-insensitively")
	}
	if fp.BodyMatches("welcome home") {
		t.Error("should not match unrelated body")
	}

	empty := Fingerprint{Fingerprint: ""}
	if empty.BodyMatches("anything") {
		t.Error("empty fingerprint must never match")
	}
}
