package claims_test

import (
	"encoding/json"
	"testing"

	"github.com/sareenv/sso/internal/claims"
)

func TestValidateAudience(t *testing.T) {
	extractor := claims.NewClaimExtractor()

	tests := []struct {
		name      string
		aud       any
		expected  string
		expectErr bool
	}{
		{
			name:      "single string matching audience",
			aud:       "test-client-id",
			expected:  "test-client-id",
			expectErr: false,
		},
		{
			name:      "single string mismatched audience",
			aud:       "other-client-id",
			expected:  "test-client-id",
			expectErr: true,
		},
		{
			name:      "slice of any containing matching audience",
			aud:       []any{"other-client-id", "test-client-id"},
			expected:  "test-client-id",
			expectErr: false,
		},
		{
			name:      "slice of any without matching audience",
			aud:       []any{"other-client-id", "another-client-id"},
			expected:  "test-client-id",
			expectErr: true,
		},
		{
			name:      "slice of string containing matching audience",
			aud:       []string{"other-client-id", "test-client-id"},
			expected:  "test-client-id",
			expectErr: false,
		},
		{
			name:      "slice of string without matching audience",
			aud:       []string{"other-client-id", "another-client-id"},
			expected:  "test-client-id",
			expectErr: true,
		},
		{
			name:      "unsupported audience type",
			aud:       12345,
			expected:  "test-client-id",
			expectErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := extractor.ValidateAudience(tc.aud, tc.expected)
			if tc.expectErr && err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !tc.expectErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestUserClaims_JSONUnmarshal(t *testing.T) {
	rawJSON := `{
		"iss": "https://auth.example.com",
		"sub": "user-12345",
		"aud": "test-client-id",
		"exp": 1700000000,
		"iat": 1699996400,
		"email": "user@example.com",
		"email_verified": true,
		"preferred_username": "john_doe",
		"urn:zitadel:iam:org:project:roles": ["admin", "editor"]
	}`

	var userClaims claims.UserClaims
	if err := json.Unmarshal([]byte(rawJSON), &userClaims); err != nil {
		t.Fatalf("failed to unmarshal JSON into UserClaims: %v", err)
	}

	if userClaims.Issuer != "https://auth.example.com" {
		t.Errorf("expected issuer 'https://auth.example.com', got '%s'", userClaims.Issuer)
	}
	if userClaims.Subject != "user-12345" {
		t.Errorf("expected subject 'user-12345', got '%s'", userClaims.Subject)
	}
	if userClaims.Email != "user@example.com" {
		t.Errorf("expected email 'user@example.com', got '%s'", userClaims.Email)
	}
	if !userClaims.EmailVerified {
		t.Errorf("expected email_verified true, got false")
	}
	if userClaims.PreferredUsername != "john_doe" {
		t.Errorf("expected preferred_username 'john_doe', got '%s'", userClaims.PreferredUsername)
	}
	if len(userClaims.Roles) != 2 || userClaims.Roles[0] != "admin" || userClaims.Roles[1] != "editor" {
		t.Errorf("expected roles [admin editor], got %v", userClaims.Roles)
	}
}
