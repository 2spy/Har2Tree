package har_test

import (
	"testing"

	"github.com/2spy/Har2Tree/internal/har"
)

func TestClassifyEntry(t *testing.T) {
	opts := har.FilterOptions{}

	cases := []struct {
		name  string
		entry har.Entry
		want  har.FilterDecision
	}{
		{
			name: "drop static image",
			entry: har.Entry{
				Request:  har.Request{Method: "GET", URL: "https://shop.example.com/static/banner.webp"},
				Response: har.Response{Status: 200, Content: har.Content{MimeType: "image/webp"}},
			},
			want: har.DecisionDropAsset,
		},
		{
			name: "drop google ads collect",
			entry: har.Entry{
				Request:  har.Request{Method: "POST", URL: "https://www.google.com/ccm/collect?en=page_view"},
				Response: har.Response{Status: 200, Content: har.Content{MimeType: "text/plain"}},
			},
			want: har.DecisionDropNoise,
		},
		{
			name: "drop OPTIONS preflight",
			entry: har.Entry{
				Request:  har.Request{Method: "OPTIONS", URL: "https://api.example.com/v1/cart"},
				Response: har.Response{Status: 204},
			},
			want: har.DecisionDropNoise,
		},
		{
			name: "keep JSON API POST",
			entry: har.Entry{
				Request:  har.Request{Method: "POST", URL: "https://api.example.com/v1/login"},
				Response: har.Response{Status: 200, Content: har.Content{MimeType: "application/json"}},
			},
			want: har.DecisionKeep,
		},
		{
			name: "keep redirect even with .js path",
			entry: har.Entry{
				Request:  har.Request{Method: "GET", URL: "https://auth.example.com/step.js"},
				Response: har.Response{Status: 302, RedirectURL: "https://auth.example.com/next"},
			},
			want: har.DecisionKeep,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := har.ClassifyEntry(tc.entry, opts); got != tc.want {
				t.Fatalf("ClassifyEntry() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestNormalizeHTTPVersionAndRootDomain(t *testing.T) {
	if got := har.NormalizeHTTPVersion("HTTP/2.0"); got != "h2" {
		t.Fatalf("got %q, want h2", got)
	}
	if got := har.NormalizeHTTPVersion("http/1.1"); got != "h1.1" {
		t.Fatalf("got %q, want h1.1", got)
	}
	if got := har.NormalizeHTTPVersion("h3-Q050"); got != "h3" {
		t.Fatalf("got %q, want h3", got)
	}
	if got := har.RootDomain("api.checkout.shop.co.uk"); got != "shop.co.uk" {
		t.Fatalf("got %q, want shop.co.uk", got)
	}
	if got := har.RootDomain("api.example.com"); got != "example.com" {
		t.Fatalf("got %q, want example.com", got)
	}
}
