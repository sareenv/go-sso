package handlers_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/sareenv/sso/internal/handlers"
	"golang.org/x/oauth2"
)

func init() {
	gin.SetMode(gin.TestMode)
}

func TestLogin_Success_PKCE(t *testing.T) {
	oauthConfig := &oauth2.Config{
		ClientID:    "test-client-id",
		RedirectURL: "http://localhost:8080/auth/callback",
		Endpoint: oauth2.Endpoint{
			AuthURL:  "https://auth.example.com/oauth/v2/auth",
			TokenURL: "https://auth.example.com/oauth/v2/token",
		},
		Scopes: []string{"openid", "profile", "email"},
	}

	handler := handlers.NewAuthHandler(nil, nil, &handlers.Config{
		ClientID:    "test-client-id",
		RedirectURL: "http://localhost:8080/auth/callback",
	}, oauthConfig)

	router := gin.New()
	router.GET("/auth/login", handler.Login)

	req, err := http.NewRequest(http.MethodGet, "/auth/login?code_challenge=test_challenge_123", nil)
	if err != nil {
		t.Fatalf("failed to create request: %v", err)
	}

	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected status %d, got %d", http.StatusTemporaryRedirect, w.Code)
	}

	location := w.Header().Get("Location")
	if location == "" {
		t.Fatalf("expected Location header to be set")
	}

	parsedURL, err := url.Parse(location)
	if err != nil {
		t.Fatalf("failed to parse redirect URL: %v", err)
	}

	if parsedURL.Scheme != "https" || parsedURL.Host != "auth.example.com" || parsedURL.Path != "/oauth/v2/auth" {
		t.Errorf("unexpected redirect URL base: %s", location)
	}

	query := parsedURL.Query()
	state := query.Get("state")
	if state == "" {
		t.Errorf("expected state parameter in redirect URL")
	}
	if query.Get("client_id") != "test-client-id" {
		t.Errorf("expected client_id 'test-client-id', got '%s'", query.Get("client_id"))
	}
	if query.Get("redirect_uri") != "http://localhost:8080/auth/callback" {
		t.Errorf("expected redirect_uri 'http://localhost:8080/auth/callback', got '%s'", query.Get("redirect_uri"))
	}
	if query.Get("code_challenge") != "test_challenge_123" {
		t.Errorf("expected code_challenge 'test_challenge_123', got '%s'", query.Get("code_challenge"))
	}
	if query.Get("code_challenge_method") != "S256" {
		t.Errorf("expected default code_challenge_method 'S256', got '%s'", query.Get("code_challenge_method"))
	}
}

func TestLogin_Success_PKCE_CustomStateAndMethod(t *testing.T) {
	oauthConfig := &oauth2.Config{
		ClientID:    "test-client-id",
		RedirectURL: "http://localhost:8080/auth/callback",
		Endpoint: oauth2.Endpoint{
			AuthURL:  "https://auth.example.com/oauth/v2/auth",
			TokenURL: "https://auth.example.com/oauth/v2/token",
		},
		Scopes: []string{"openid", "profile", "email"},
	}

	handler := handlers.NewAuthHandler(nil, nil, &handlers.Config{
		ClientID:    "test-client-id",
		RedirectURL: "http://localhost:8080/auth/callback",
	}, oauthConfig)

	router := gin.New()
	router.GET("/auth/login", handler.Login)

	req, err := http.NewRequest(http.MethodGet, "/auth/login?code_challenge=xyz789&code_challenge_method=plain&state=my-client-state", nil)
	if err != nil {
		t.Fatalf("failed to create request: %v", err)
	}

	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected status %d, got %d", http.StatusTemporaryRedirect, w.Code)
	}

	location := w.Header().Get("Location")
	parsedURL, err := url.Parse(location)
	if err != nil {
		t.Fatalf("failed to parse redirect URL: %v", err)
	}

	query := parsedURL.Query()
	if query.Get("state") != "my-client-state" {
		t.Errorf("expected state 'my-client-state', got '%s'", query.Get("state"))
	}
	if query.Get("code_challenge") != "xyz789" {
		t.Errorf("expected code_challenge 'xyz789', got '%s'", query.Get("code_challenge"))
	}
	if query.Get("code_challenge_method") != "plain" {
		t.Errorf("expected code_challenge_method 'plain', got '%s'", query.Get("code_challenge_method"))
	}
}

func TestLogin_MissingCodeChallenge(t *testing.T) {
	oauthConfig := &oauth2.Config{
		ClientID:    "test-client-id",
		RedirectURL: "http://localhost:8080/auth/callback",
		Endpoint: oauth2.Endpoint{
			AuthURL:  "https://auth.example.com/oauth/v2/auth",
			TokenURL: "https://auth.example.com/oauth/v2/token",
		},
		Scopes: []string{"openid", "profile", "email"},
	}

	handler := handlers.NewAuthHandler(nil, nil, &handlers.Config{
		ClientID:    "test-client-id",
		RedirectURL: "http://localhost:8080/auth/callback",
	}, oauthConfig)

	router := gin.New()
	router.GET("/auth/login", handler.Login)

	req, err := http.NewRequest(http.MethodGet, "/auth/login", nil)
	if err != nil {
		t.Fatalf("failed to create request: %v", err)
	}

	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected status 400, got %d", w.Code)
	}
}

func TestLogin_MissingOAuthConfig(t *testing.T) {
	handler := handlers.NewAuthHandler(nil, nil, nil, nil)

	router := gin.New()
	router.GET("/auth/login", handler.Login)

	req, err := http.NewRequest(http.MethodGet, "/auth/login?code_challenge=abc", nil)
	if err != nil {
		t.Fatalf("failed to create request: %v", err)
	}

	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected status 500, got %d", w.Code)
	}
}

func TestVerifyToken_MissingToken(t *testing.T) {
	handler := handlers.NewAuthHandler(nil, nil, &handlers.Config{
		ClientID: "test-client",
	}, nil)

	router := gin.New()
	router.POST("/auth/verify", handler.VerifyToken)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "/auth/verify", nil)
	if err != nil {
		t.Fatalf("failed to create request: %v", err)
	}

	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected status 400, got %d", w.Code)
	}
}

func TestCallback_MissingOAuthConfig(t *testing.T) {
	handler := handlers.NewAuthHandler(nil, nil, nil, nil)

	router := gin.New()
	router.GET("/auth/callback", handler.Callback)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "/auth/callback?code=abc", nil)
	if err != nil {
		t.Fatalf("failed to create request: %v", err)
	}

	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected status 500, got %d", w.Code)
	}
}

func TestCallback_ErrorParam(t *testing.T) {
	oauthConfig := &oauth2.Config{
		ClientID: "test-client",
	}
	handler := handlers.NewAuthHandler(nil, nil, nil, oauthConfig)

	router := gin.New()
	router.GET("/auth/callback", handler.Callback)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "/auth/callback?error=access_denied&error_description=user_cancelled", nil)
	if err != nil {
		t.Fatalf("failed to create request: %v", err)
	}

	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected status 400, got %d", w.Code)
	}
}

func TestCallback_MissingCode(t *testing.T) {
	oauthConfig := &oauth2.Config{
		ClientID: "test-client",
	}
	handler := handlers.NewAuthHandler(nil, nil, nil, oauthConfig)

	router := gin.New()
	router.GET("/auth/callback", handler.Callback)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "/auth/callback", nil)
	if err != nil {
		t.Fatalf("failed to create request: %v", err)
	}

	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected status 400, got %d", w.Code)
	}
}

func TestCallback_TokenExchange_Success(t *testing.T) {
	// Setup mock token endpoint
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.Form.Get("grant_type") != "authorization_code" {
			http.Error(w, "invalid grant_type", http.StatusBadRequest)
			return
		}
		if r.Form.Get("code") != "valid-auth-code" {
			http.Error(w, "invalid code", http.StatusBadRequest)
			return
		}
		if r.Form.Get("code_verifier") != "test-verifier-123" {
			http.Error(w, "invalid code_verifier", http.StatusBadRequest)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"access_token": "mock-access-token-xyz",
			"token_type": "Bearer",
			"expires_in": 3600,
			"refresh_token": "mock-refresh-token"
		}`))
	}))
	defer tokenServer.Close()

	oauthConfig := &oauth2.Config{
		ClientID:    "test-client-id",
		RedirectURL: "http://localhost:8080/auth/callback",
		Endpoint: oauth2.Endpoint{
			TokenURL: tokenServer.URL,
		},
	}

	handler := handlers.NewAuthHandler(nil, nil, &handlers.Config{
		ClientID:    "test-client-id",
		RedirectURL: "http://localhost:8080/auth/callback",
	}, oauthConfig)

	router := gin.New()
	router.GET("/auth/callback", handler.Callback)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "/auth/callback?code=valid-auth-code&code_verifier=test-verifier-123", nil)
	if err != nil {
		t.Fatalf("failed to create request: %v", err)
	}

	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d (body: %s)", w.Code, w.Body.String())
	}
}
