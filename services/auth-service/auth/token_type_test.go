package auth

import (
	"testing"
	"time"
)

func TestTokenTypesAreNotInterchangeable(t *testing.T) {
	issuer := TokenIssuer{
		Secret:        []byte("0123456789abcdef0123456789abcdef"),
		AccessExpiry:  15 * time.Minute,
		RefreshExpiry: time.Hour,
	}
	now := time.Now().UTC()

	access, _, err := issuer.GenerateAccessToken("u1", "a@example.test", "admin", now)
	if err != nil {
		t.Fatal(err)
	}
	refresh, _, err := issuer.GenerateRefreshToken("u1", "jti-1", now)
	if err != nil {
		t.Fatal(err)
	}
	twoFactor, _, err := issuer.GenerateTwoFactorToken("u1", "a@example.test", "admin", now)
	if err != nil {
		t.Fatal(err)
	}

	parsers := map[string]func(string) error{
		"access":     func(raw string) error { _, err := issuer.ParseAccessToken(raw); return err },
		"refresh":    func(raw string) error { _, err := issuer.ParseRefreshToken(raw); return err },
		"two-factor": func(raw string) error { _, err := issuer.ParseTwoFactorToken(raw); return err },
	}
	tokens := map[string]string{"access": access, "refresh": refresh, "two-factor": twoFactor}

	for tokenName, raw := range tokens {
		for parserName, parse := range parsers {
			t.Run(tokenName+" token in "+parserName+" parser", func(t *testing.T) {
				err := parse(raw)
				if tokenName == parserName && err != nil {
					t.Fatalf("valid token rejected: %v", err)
				}
				if tokenName != parserName && err == nil {
					t.Fatal("wrong token type accepted")
				}
			})
		}
	}
}
