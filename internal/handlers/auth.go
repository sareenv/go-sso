package handlers

import (
	"net/http"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/gin-gonic/gin"
)

type AuthHandler struct {
	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
	config   *Config
}

type Config struct {
	ClientID    string
	RedirectURL string
}

// NewAuthHandler creates a new auth handler with the OIDC client injected
func NewAuthHandler(provider *oidc.Provider, verifier *oidc.IDTokenVerifier, cfg *Config) *AuthHandler {
	return &AuthHandler{
		provider: provider,
		verifier: verifier,
		config:   cfg,
	}
}

// Login initiates the OIDC login flow
func (h *AuthHandler) Login(c *gin.Context) {
	// TODO: Implement OAuth2 flow with state parameter
	// 1. generate the state parameter for protection against CSRF attacks
	// 2. save the state in the cookie or session.
	// 3
	c.JSON(http.StatusOK, gin.H{
		"message": "Login endpoint",
		"issuer":  h.provider.Endpoint().AuthURL,
	})
}

// Callback handles the OIDC callback
func (h *AuthHandler) Callback(c *gin.Context) {
	// 1. stored state parameter
	storedState, err := c.Cookie("oauth_state")
	if err != nil {
		c.AbortWithError(http.StatusBadRequest, err)
		return
	}

	queryState := c.Query("state")
	if queryState != storedState {
		c.AbortWithError(http.StatusBadRequest, err)
		return
	}
	// todo: exchange code for tokens.
	c.JSON(http.StatusOK, gin.H{
		"message": "Callback endpoint",
	})
}

// VerifyToken verifies an ID token
func (h *AuthHandler) VerifyToken(c *gin.Context) {
	// TODO: Extract and verify token from request
	c.JSON(http.StatusOK, gin.H{
		"message": "Verify token endpoint",
	})
}
