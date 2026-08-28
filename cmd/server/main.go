package main

import (
	"context"
	"log"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/gin-gonic/gin"
	"github.com/sareenv/sso/internal/config"
	"github.com/sareenv/sso/internal/handlers"
)

type OIDCClient struct {
	Provider *oidc.Provider
	Verifier *oidc.IDTokenVerifier
}

func NewOIDCClient(config *config.Config) (*OIDCClient, error) {
	provider, err := oidc.NewProvider(context.Background(), config.IssuerURL)
	if err != nil {
		return nil, err
	}

	verifier := provider.Verifier(&oidc.Config{ClientID: config.ClientID})
	return &OIDCClient{
		Provider: provider,
		Verifier: verifier,
	}, nil
}

func setupRouter(client *OIDCClient, cfg *config.Config) *gin.Engine {
	router := gin.Default()

	// Create handler config
	handlerCfg := &handlers.Config{
		ClientID:    cfg.ClientID,
		RedirectURL: cfg.RedirectURL,
	}

	// Initialize auth handler with OIDC client (created once)
	authHandler := handlers.NewAuthHandler(client.Provider, client.Verifier, handlerCfg)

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
	client, err := NewOIDCClient(cfg)
	if err != nil {
		logger.Fatalf("Failed to create OIDC client: %v", err)
	}
	logger.Println("OIDC client initialized successfully")

	// Setup router with injected dependencies
	// we need to pass these dep because of oidc client and loading the
	// other information like port from the cfg
	router := setupRouter(client, cfg)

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
