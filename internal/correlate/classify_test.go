package correlate_test

import (
	"testing"

	"github.com/2spy/Har2Tree/internal/correlate"
)

func TestCorrelatableAndOpaqueFilters(t *testing.T) {
	// Plain words and dotted component slugs must NOT be treated as dynamic tokens or opaque crypto.
	for _, word := range []string{"default", "production", "disabled", "shipping", "payment", "component-messenger", "checkout.payment.method.lyra_standard.script"} {
		if correlate.IsCorrelatableValue("state", word) {
			t.Errorf("expected plain word/slug %q to NOT be correlatable", word)
		}
		if ok, _ := correlate.IsLikelyOpaque("id", word); ok {
			t.Errorf("expected plain word/slug %q to NOT be opaque", word)
		}
	}

	// Real tokens/hashes MUST be correlatable.
	for _, tok := range []string{"csrf_tok_9988776655", "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"} {
		if !correlate.IsCorrelatableValue("token", tok) {
			t.Errorf("expected token %q to be correlatable", tok)
		}
	}

	if kind, ok := correlate.DetectGenerated("550e8400-e29b-41d4-a716-446655440000"); !ok || kind != "uuid4" {
		t.Errorf("expected uuid4, got %q (%v)", kind, ok)
	}
	if kind, ok := correlate.DetectGenerated("1733536802000"); !ok || kind != "unix_ms" {
		t.Errorf("expected unix_ms, got %q (%v)", kind, ok)
	}
	if !correlate.IsTrackingCookie("_ga_6PVYBLJT0Y") || !correlate.IsTrackingCookie("_fbp") {
		t.Errorf("expected analytics cookies to be flagged")
	}
	if correlate.IsTrackingCookie("PHPSESSID") || correlate.IsTrackingCookie("form_key") {
		t.Errorf("session/csrf cookies must not be flagged as tracking")
	}
}
