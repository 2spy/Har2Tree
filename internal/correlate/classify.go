package correlate

import (
	"fmt"
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"
)

var (
	reUUID    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reISO8601 = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})$`)
	reEmail   = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)
	reHex     = regexp.MustCompile(`^[0-9a-fA-F]+$`)
	reBase64  = regexp.MustCompile(`^[A-Za-z0-9+/=_\-]+$`)
	reJWT     = regexp.MustCompile(`^eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+$`)
	reDigits  = regexp.MustCompile(`^\d+$`)
	reSlug    = regexp.MustCompile(`^[a-z][a-z0-9._\-]{2,}$`)
	reAlpha   = regexp.MustCompile(`^[a-zA-Z._\-]+$`)
)

// ShannonEntropy returns the Shannon entropy in bits per character.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	total := float64(len(s))
	var h float64
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / total
		h -= p * math.Log2(p)
	}
	return h
}

// DetectCharset classifies the character set of an opaque token.
func DetectCharset(s string) string {
	if reJWT.MatchString(s) {
		return "jwt"
	}
	if reDigits.MatchString(s) {
		return "numeric"
	}
	if reHex.MatchString(s) {
		return "hex"
	}
	if reBase64.MatchString(s) {
		if strings.ContainsAny(s, "_-") {
			return "base64url"
		}
		return "base64"
	}
	return "mixed"
}

// IsTrackingCookie returns true for analytics / consent cookies that add noise without affecting API auth.
func IsTrackingCookie(name string) bool {
	l := strings.ToLower(strings.TrimSpace(name))
	switch l {
	case "_ga", "_gid", "_gat", "_fbp", "_fbc", "_gcl_au", "_gcl_aw", "_gcl_dc",
		"_ttp", "_uetsid", "_uetvid", "_clck", "_clsk",
		"cookieconsent", "optanonconsent", "optanonalertboxclosed", "didomi_token",
		"__utma", "__utmb", "__utmc", "__utmz", "__utmt",
		"_pin_unauth", "_scid", "_sctr", "cto_bundle":
		return true
	}
	prefixes := []string{"_ga_", "_gat_", "_gcl_", "_hj", "_tt_", "_cs_", "abtasty", "_pk_"}
	for _, p := range prefixes {
		if strings.HasPrefix(l, p) {
			return true
		}
	}
	return false
}

// IsIPHeader returns true for headers that carry client or proxy IP addresses.
func IsIPHeader(lowerName string) bool {
	switch lowerName {
	case "x-forwarded-for", "x-real-ip", "cf-connecting-ip", "true-client-ip", "x-client-ip", "forwarded":
		return true
	}
	return false
}

// IsValidIP checks whether s is an IPv4 or IPv6 literal.
func IsValidIP(s string) bool {
	return net.ParseIP(strings.TrimSpace(s)) != nil
}

// IsSlugIdentifier returns true for dotted/snake/kebab lowercase identifiers like
// "checkout.payment.method.lyra_standard.script" or "component-messenger".
func IsSlugIdentifier(s string) bool {
	if !reSlug.MatchString(s) {
		return false
	}
	if !strings.ContainsAny(s, "._-") {
		return false
	}
	// If any segment looks numeric/hex-id (e.g. 4+ consecutive digits or 8+ hex chars with digits), it's a dynamic token/ID, not a static slug.
	if hasDigitRun(s, 4) || hasLongHexSegment(s) {
		return false
	}
	return true
}

func hasDigitRun(s string, minRun int) bool {
	run := 0
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			run++
			if run >= minRun {
				return true
			}
		} else {
			run = 0
		}
	}
	return false
}

func hasLongHexSegment(s string) bool {
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == '.' || r == '_' || r == '-' }) {
		if len(part) >= 8 && reHex.MatchString(part) && containsDigit(part) {
			return true
		}
	}
	return false
}

func containsDigit(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			return true
		}
	}
	return false
}

// IsCorrelatableValue returns true only when val looks like a real dynamic ID/token
// rather than a common word/enum ("default", "shipping", "production", "disabled", etc.).
func IsCorrelatableValue(keyHint, val string) bool {
	v := strings.TrimSpace(val)
	if len(v) < 6 || len(v) > 4096 {
		return false
	}
	low := strings.ToLower(v)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") || strings.Contains(v, " ") {
		return false
	}
	if IsSlugIdentifier(v) {
		return false
	}
	// Pure letters/punctuation without any digit (e.g. "default", "production", "disabled", "shipping"):
	// only allow if long & high entropy (random alphabetic token).
	if reAlpha.MatchString(v) {
		return len(v) >= 20 && ShannonEntropy(v) >= 3.6
	}
	// Contains digits or mixed symbols:
	if len(v) >= 10 {
		return true
	}
	// Shorter (6-9 chars) numeric/alnum values: only correlate if key name strongly implies an ID/token.
	k := strings.ToLower(keyHint)
	return containsAny(k, "id", "token", "key", "csrf", "xsrf", "nonce", "hash", "checksum", "code", "state", "sess", "cart", "quote", "order", "ticket", "version", "vary")
}

// DetectGenerated returns a client-side generator tag if val matches a standard format.
func DetectGenerated(val string) (string, bool) {
	v := strings.TrimSpace(val)
	if v == "" {
		return "", false
	}
	if reUUID.MatchString(v) {
		return "uuid4", true
	}
	if reISO8601.MatchString(v) {
		return "iso8601", true
	}
	if reDigits.MatchString(v) {
		if len(v) == 13 {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 1500000000000 && n <= 2200000000000 {
				return "unix_ms", true
			}
		}
		if len(v) == 10 {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 1500000000 && n <= 2200000000 {
				return "unix_s", true
			}
		}
	}
	return "", false
}

// DetectPIIType classifies sensitive user input by key hint and/or value shape.
func DetectPIIType(keyHint, val string) (string, bool) {
	v := strings.TrimSpace(val)
	if v == "" {
		return "", false
	}
	if reEmail.MatchString(v) {
		return "email", true
	}

	k := strings.ToLower(keyHint)
	switch {
	case containsAny(k, "password", "passwd", "passcode", "pwd", "secret"):
		return "password", true
	case containsAny(k, "card_number", "cardnumber", "credit_card", "creditcard", "pan", "ccnum", "cc_num"):
		return "card", true
	case containsAny(k, "cvv", "cvc", "security_code", "securitycode", "csc"):
		return "cvv", true
	case containsAny(k, "expiry", "exp_month", "exp_year", "expiration"):
		return "card_exp", true
	case containsAny(k, "iban", "bic", "routing"):
		return "bank", true
	case containsAny(k, "otp", "totp", "mfa_code", "verification_code", "sms_code"):
		return "otp", true
	case containsAny(k, "phone", "mobile", "telephone", "tel_"):
		if len(v) >= 6 {
			return "phone", true
		}
	case containsAny(k, "email", "e_mail", "e-mail", "mail"):
		if strings.Contains(v, "@") {
			return "email", true
		}
	case containsAny(k, "firstname", "first_name", "lastname", "last_name", "fullname", "full_name", "billing_name", "shipping_name"):
		if len(v) >= 2 && len(v) <= 80 {
			return "name", true
		}
	case containsAny(k, "address", "street", "postal", "zipcode", "zip_code"):
		if len(v) >= 3 && len(v) <= 120 {
			return "address", true
		}
	}

	stripped := strings.NewReplacer(" ", "", "-", "").Replace(v)
	if (len(stripped) == 15 || len(stripped) == 16) && reDigits.MatchString(stripped) && luhnValid(stripped) {
		return "card", true
	}

	return "", false
}

// IsLikelyOpaque detects unexplained high-entropy tokens (client-side signatures, encrypted blobs, nonces).
func IsLikelyOpaque(keyHint, val string) (bool, string) {
	v := strings.TrimSpace(val)
	if len(v) < 16 {
		return false, ""
	}
	low := strings.ToLower(v)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "mozilla/") {
		return false, ""
	}
	if strings.Count(v, " ") >= 2 {
		return false, ""
	}
	// Never flag human-readable component slugs like "checkout.payment.method.lyra_standard.script"
	if IsSlugIdentifier(v) {
		return false, ""
	}

	cs := DetectCharset(v)
	h := ShannonEntropy(v)

	k := strings.ToLower(keyHint)
	sigHint := containsAny(k, "sig", "sign", "hmac", "hash", "token", "nonce", "challenge", "proof", "payload", "sensor", "telemetry", "fp", "fingerprint", "attest", "enc", "cipher", "digest", "checksum", "csrf", "xsrf", "auth")

	isOpaque := false
	switch {
	case cs == "jwt":
		isOpaque = true
	case cs == "hex" && len(v) >= 24 && h >= 3.0:
		isOpaque = true
	case (cs == "base64" || cs == "base64url") && len(v) >= 24 && h >= 3.8:
		isOpaque = true
	case len(v) >= 32 && h >= 4.0 && containsDigit(v):
		isOpaque = true
	case sigHint && len(v) >= 16 && h >= 3.2 && containsDigit(v):
		isOpaque = true
	}

	if !isOpaque {
		return false, ""
	}
	return true, fmt.Sprintf("len=%d,charset=%s,H=%.2f", len(v), cs, h)
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func luhnValid(digits string) bool {
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if d < 0 || d > 9 {
			return false
		}
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}
