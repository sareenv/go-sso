package config

import (
	"log"
	"os"

	"github.com/joho/godotenv"
)

type Config struct {
	IssuerURL   string
	ClientID    string
	Port        string
	RedirectURL string
}

func LoadConfig(env string) *Config {
	if env != "" {
		err := godotenv.Load(env)
		if err != nil {
			log.Fatalf("Error loading .env file: %v", err)
		}
	} else {
		log.Fatal("No env was mentioned in the method to load the config")
	}

	return &Config{
		IssuerURL:   os.Getenv("ISSUER_URL"),
		ClientID:    os.Getenv("CLIENT_ID"),
		Port:        os.Getenv("PORT"),
		RedirectURL: os.Getenv("REDIRECT_URL"),
	}
}
