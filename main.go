package main

import (
	"context"
	"log"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/sareenv/sso/config"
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

func main() {
	logger := log.Default()
	logger.Println("Starting OIDC client...")
	// creating the config for the OIDC client
	config := config.LoadConfig(".env")
	client, err := NewOIDCClient(config)
	if err != nil {
		logger.Fatalf("Failed to create OIDC client: %v", err)
	}
	logger.Printf("Client is %+v", client)
}
