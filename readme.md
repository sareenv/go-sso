# SSO with OIDC

<img src="assets/poster.jpeg" alt="Project Poster" width="300">

A Go implementation of Single Sign-On (SSO) using OpenID Connect (OIDC) protocol. This project demonstrates how to build SSO authentication from scratch in Go.

## Features
- OIDC provider integration
- ID token verification
- Configuration management via environment variables
- Clean, modular architecture

## Dependencies

- [go-oidc](https://github.com/coreos/go-oidc) - OpenID Connect client library
- [godotenv](https://github.com/joho/godotenv) - Environment variable management

## Getting Started

### Prerequisites

- Go 1.21 or higher
- An OIDC provider (e.g., Auth0, Okta, Keycloak, Google)

### Configuration

Create a `.env` file in the project root:

```env
ISSUER_URL=your-oidc-provider-url
CLIENT_ID=your-client-id
```

### Running

```bash
go mod download
go run main.go
```

## Disclaimer

This repository is provided as-is for educational and prototyping purposes. The code is open for reuse and modification, but comes with no warranty. Please review and adapt it to your specific security requirements before using in production.

## Credits

Poster design created with [Google Gemini](https://gemini.google.com/).