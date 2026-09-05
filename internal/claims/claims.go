package claims

import (
	"errors"
	"fmt"

	"github.com/coreos/go-oidc/v3/oidc"
)

// UserClaims represents user claims extractable from OIDC ID tokens.
type UserClaims struct {
	Issuer            string   `json:"iss"`
	Subject           string   `json:"sub"` // the ID of the user unique to the user.
	Audience          any      `json:"aud"` // this can be a string or array of strings.
	Expiry            int64    `json:"exp"`
	IssuedAt          int64    `json:"iat"`
	Email             string   `json:"email"`
	EmailVerified     bool     `json:"email_verified"`
	PreferredUsername string   `json:"preferred_username"`
	Roles             []string `json:"urn:zitadel:iam:org:project:roles"`
}

// ClaimExtractor handles extracting and validating user claims from ID tokens.
type ClaimExtractor struct{}

// NewClaimExtractor returns a new instance of ClaimExtractor.
func NewClaimExtractor() *ClaimExtractor {
	return &ClaimExtractor{}
}

// ExtractClaims extracts and validates UserClaims from the provided IDToken against the expected clientID.
func (c *ClaimExtractor) ExtractClaims(idToken *oidc.IDToken, clientID string) (*UserClaims, error) {
	var userClaims *UserClaims
	if err := idToken.Claims(&userClaims); err != nil {
		return nil, fmt.Errorf("failed to unmarshal token claims: %w", err)
	}
	// check the token issuer
	if userClaims.Issuer == "" {
		return nil, errors.New("invalid issuer")
	}

	// check the token audience
	if err := c.ValidateAudience(userClaims.Audience, clientID); err != nil {
		return nil, fmt.Errorf("invalid audience: %w", err)
	}

	return userClaims, nil
}

// ValidateAudience verifies that the expected client ID exists within the audience field.
func (c *ClaimExtractor) ValidateAudience(aud any, expected string) error {
	switch aud := aud.(type) {
	case string:
		if aud == expected {
			return nil
		}
	case []string:
		for _, str := range aud {
			if str == expected {
				return nil
			}
		}
	case []any:
		for _, a := range aud {
			if str, ok := a.(string); ok && str == expected {
				return nil
			}
		}
	}
	return fmt.Errorf("invalid audience: expected %s", expected)
}
