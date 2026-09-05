package handlers

import (
	"cmp"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/gin-gonic/gin"
	"github.com/sareenv/sso/internal/claims"
	"golang.org/x/oauth2"
)

type AuthHandler struct {
	provider     *oidc.Provider
	verifier     *oidc.IDTokenVerifier
	config       *Config
	oauth2Config *oauth2.Config
	extractor    *claims.ClaimExtractor
}

type Config struct {
	ClientID    string
	RedirectURL string
}

// NewAuthHandler creates a new auth handler with the OIDC client injected
func NewAuthHandler(provider *oidc.Provider, verifier *oidc.IDTokenVerifier, cfg *Config, oauthConfig *oauth2.Config) *AuthHandler {
	if oauthConfig == nil && provider != nil && cfg != nil {
		oauthConfig = &oauth2.Config{
			ClientID:    cfg.ClientID,
			RedirectURL: cfg.RedirectURL,
			Scopes:      []string{oidc.ScopeOpenID, "profile", "email"},
			Endpoint:    provider.Endpoint(),
		}
	}
	return &AuthHandler{
		provider:     provider,
		verifier:     verifier,
		config:       cfg,
		oauth2Config: oauthConfig,
		extractor:    claims.NewClaimExtractor(),
	}
}

func generateState(length int) (string, error) {
	b := make([]byte, length)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Login initiates the OIDC login flow with PKCE support
func (h *AuthHandler) Login(c *gin.Context) {
	if h.oauth2Config == nil {
		_ = c.AbortWithError(http.StatusInternalServerError, errors.New("oauth2 config is not configured"))
		return
	}

	codeChallenge := c.Query("code_challenge")
	if codeChallenge == "" {
		_ = c.AbortWithError(http.StatusBadRequest, errors.New("missing code_challenge parameter"))
		return
	}

	codeChallengeMethod := cmp.Or(c.Query("code_challenge_method"), "S256")

	state := c.Query("state")
	if state == "" {
		var err error
		state, err = generateState(32)
		if err != nil {
			_ = c.AbortWithError(http.StatusInternalServerError, errors.New("failed to generate state parameter"))
			return
		}
	}

	authURL := h.oauth2Config.AuthCodeURL(
		state,
		oauth2.SetAuthURLParam("code_challenge", codeChallenge),
		oauth2.SetAuthURLParam("code_challenge_method", codeChallengeMethod),
	)
	c.Redirect(http.StatusTemporaryRedirect, authURL)
}

// Callback handles the OIDC callback
func (h *AuthHandler) Callback(c *gin.Context) {
	if h.oauth2Config == nil {
		_ = c.AbortWithError(http.StatusInternalServerError, errors.New("oauth2 config is not configured"))
		return
	}

	if errParam := c.Query("error"); errParam != "" {
		errDesc := cmp.Or(c.Query("error_description"), errParam)
		_ = c.AbortWithError(http.StatusBadRequest, errors.New(errDesc))
		return
	}

	code := c.Query("code")
	if code == "" {
		_ = c.AbortWithError(http.StatusBadRequest, errors.New("missing authorization code"))
		return
	}

	var opts []oauth2.AuthCodeOption
	if codeVerifier := cmp.Or(c.Query("code_verifier"), c.GetHeader("X-Code-Verifier")); codeVerifier != "" {
		opts = append(opts, oauth2.SetAuthURLParam("code_verifier", codeVerifier))
	}

	token, err := h.oauth2Config.Exchange(c.Request.Context(), code, opts...)
	if err != nil {
		_ = c.AbortWithError(http.StatusBadRequest, errors.New("failed to exchange authorization code: "+err.Error()))
		return
	}

	rawIDToken, ok := token.Extra("id_token").(string)
	var userClaims *claims.UserClaims
	if ok && rawIDToken != "" && h.verifier != nil {
		idToken, err := h.verifier.Verify(c.Request.Context(), rawIDToken)
		if err != nil {
			_ = c.AbortWithError(http.StatusUnauthorized, errors.New("failed to verify ID token: "+err.Error()))
			return
		}
		if h.extractor != nil && h.config != nil {
			userClaims, err = h.extractor.ExtractClaims(idToken, h.config.ClientID)
			if err != nil {
				_ = c.AbortWithError(http.StatusUnauthorized, errors.New("failed to extract claims: "+err.Error()))
				return
			}
		}
	}

	response := gin.H{
		"access_token":  token.AccessToken,
		"token_type":    token.TokenType,
		"refresh_token": token.RefreshToken,
		"expiry":        token.Expiry,
	}
	if rawIDToken != "" {
		response["id_token"] = rawIDToken
	}
	if userClaims != nil {
		response["claims"] = userClaims
	}

	c.JSON(http.StatusOK, response)
}

// VerifyToken verifies an ID token and extracts/validates its claims
func (h *AuthHandler) VerifyToken(c *gin.Context) {
	// assume the access token is extracted from the request
	rawToken := c.GetHeader("Authorization")
	if rawToken == "" {
		_ = c.AbortWithError(http.StatusBadRequest, errors.New("missing access token"))
		return
	}
	// if the raw token has a prefix bearer, remove it.
	if len(rawToken) > 7 && rawToken[:7] == "Bearer " {
		rawToken = rawToken[7:]
	}
	idToken, err := h.verifier.Verify(c, rawToken)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{
			"message": "Invalid access token",
		})
		return
	}

	userClaims, err := h.extractor.ExtractClaims(idToken, h.config.ClientID)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{
			"message": err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"status": http.StatusOK,
		"claims": userClaims,
	})
}
