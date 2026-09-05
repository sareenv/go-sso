package main

import (
	"context"
	"log"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/gin-gonic/gin"
	"github.com/sareenv/sso/internal/config"
	"github.com/sareenv/sso/internal/handlers"
	"golang.org/x/oauth2"
)

type OIDCClient struct {
	Provider *oidc.Provider
	Verifier *oidc.IDTokenVerifier
}

func NewOIDCClient(config *config.Config) (*OIDCClient, *oauth2.Config, error) {
	provider, err := oidc.NewProvider(
		context.Background(),
		config.IssuerURL,
	)
	if err != nil {
		return nil, nil, err
	}

	oauthConfig := &oauth2.Config{
		ClientID:    config.ClientID,
		RedirectURL: config.RedirectURL,
		Scopes:      []string{oidc.ScopeOpenID, "profile", "email"},
		Endpoint:    provider.Endpoint(),
	}

	verifier := provider.Verifier(&oidc.Config{ClientID: config.ClientID})
	return &OIDCClient{
		Provider: provider,
		Verifier: verifier,
	}, oauthConfig, nil
}

func setupRouter(client *OIDCClient, oauthConfig *oauth2.Config, cfg *config.Config) *gin.Engine {
	router := gin.Default()

	// Create handler config
	handlerCfg := &handlers.Config{
		ClientID:    cfg.ClientID,
		RedirectURL: cfg.RedirectURL,
	}

	// Initialize auth handler with OIDC client (created once)
	authHandler := handlers.NewAuthHandler(client.Provider, client.Verifier, handlerCfg, oauthConfig)

	// A group for auth-related routes
	authGroup := router.Group("/auth")
	{
		authGroup.GET("/login", authHandler.Login)
		authGroup.GET("/callback", authHandler.Callback)
		authGroup.POST("/verify", authHandler.VerifyToken)
	}
	return router
}

func main() {
	logger := log.Default()
	logger.Println("Starting SSO server...")

	// Load configuration
	cfg := config.LoadConfig(".env")

	// Create OIDC client once at startup
	client, oauthConfig, err := NewOIDCClient(cfg)
	if err != nil {
		logger.Fatalf("Failed to create OIDC client: %v", err)
	}
	logger.Println("OIDC client initialized successfully")

	router := setupRouter(client, oauthConfig, cfg)

	// Determine port
	port := cfg.Port
	if port == "" {
		port = "8080"
	}

	// Start server
	logger.Printf("Server starting on port %s", port)
	if err := router.Run(":" + port); err != nil {
		logger.Fatalf("Failed to start server: %v", err)
	}
}
