package feishu_oauth2

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
)

// RedirectManager handles URL preservation and redirection logic for SSO
type RedirectManager struct {
	authServiceURL string
}

// NewRedirectManager creates a new RedirectManager
func NewRedirectManager(authServiceURL string) *RedirectManager {
	return &RedirectManager{
		authServiceURL: authServiceURL,
	}
}

// BuildOriginalURL reconstructs the original URL from the request
func BuildOriginalURL(r *http.Request) string {
	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
	}

	// Check for forwarded proto header (for reverse proxies)
	if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
		scheme = proto
	}

	host := r.Host
	if forwardedHost := r.Header.Get("X-Forwarded-Host"); forwardedHost != "" {
		host = forwardedHost
	}

	return fmt.Sprintf("%s://%s%s", scheme, host, r.RequestURI)
}

// RedirectToAuthService redirects the user to the auth service with the original URL preserved
func (rm *RedirectManager) RedirectToAuthService(w http.ResponseWriter, r *http.Request) {
	originalURL := BuildOriginalURL(r)

	// Encode the original URL
	encodedURL := url.QueryEscape(originalURL)

	// Build redirect URL to auth service
	redirectURL := fmt.Sprintf("%s?redirect=%s", rm.authServiceURL, encodedURL)

	http.Redirect(w, r, redirectURL, http.StatusFound)
}

// GetRedirectURL extracts the redirect URL from query parameters
func GetRedirectURL(r *http.Request) (string, error) {
	redirectParam := r.URL.Query().Get("redirect")
	if redirectParam == "" {
		return "", fmt.Errorf("no redirect parameter found")
	}

	// Decode the redirect URL
	decodedURL, err := url.QueryUnescape(redirectParam)
	if err != nil {
		return "", fmt.Errorf("failed to decode redirect URL: %w", err)
	}

	// Validate URL
	parsedURL, err := url.Parse(decodedURL)
	if err != nil {
		return "", fmt.Errorf("invalid redirect URL: %w", err)
	}

	// Basic security check: ensure it's HTTP/HTTPS
	if parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
		return "", fmt.Errorf("invalid redirect URL scheme: %s", parsedURL.Scheme)
	}

	return decodedURL, nil
}

// RedirectToOriginalURL redirects the user back to the original URL
func RedirectToOriginalURL(w http.ResponseWriter, r *http.Request, defaultURL string) {
	redirectURL, err := GetRedirectURL(r)
	if err != nil || redirectURL == "" {
		// Fall back to default URL if redirect parameter is missing or invalid
		if defaultURL == "" {
			defaultURL = "/"
		}
		redirectURL = defaultURL
	}

	http.Redirect(w, r, redirectURL, http.StatusFound)
}

// StateManager manages OAuth state parameter for CSRF protection
type StateManager struct {
	crypto *CryptoManager
}

// NewStateManager creates a new StateManager
func NewStateManager(crypto *CryptoManager) *StateManager {
	return &StateManager{
		crypto: crypto,
	}
}

// GenerateState generates a random state parameter and signs it with the redirect URL
func (sm *StateManager) GenerateState(redirectURL string) (string, error) {
	// Generate random bytes
	randomBytes, err := GenerateRandomKey(32)
	if err != nil {
		return "", fmt.Errorf("failed to generate random state: %w", err)
	}

	// Encode random bytes
	randomState := base64.URLEncoding.EncodeToString(randomBytes)

	// Sign the state with redirect URL
	data := fmt.Sprintf("%s|%s", randomState, redirectURL)
	signature := sm.crypto.Sign([]byte(data))

	// Combine state and signature
	state := fmt.Sprintf("%s.%s", randomState, signature)

	return state, nil
}

// VerifyState verifies the state parameter and extracts the redirect URL
func (sm *StateManager) VerifyState(state string, redirectURL string) (bool, error) {
	// Split state and signature
	var randomState, signature string
	for i := len(state) - 1; i >= 0; i-- {
		if state[i] == '.' {
			randomState = state[:i]
			signature = state[i+1:]
			break
		}
	}

	if randomState == "" || signature == "" {
		return false, fmt.Errorf("invalid state format")
	}

	// Verify signature
	data := fmt.Sprintf("%s|%s", randomState, redirectURL)
	valid, err := sm.crypto.Verify([]byte(data), signature)
	if err != nil {
		return false, fmt.Errorf("failed to verify state: %w", err)
	}

	return valid, nil
}

// EncodeRedirectURL encodes a redirect URL for safe transmission
func EncodeRedirectURL(redirectURL string) string {
	return base64.URLEncoding.EncodeToString([]byte(redirectURL))
}

// DecodeRedirectURL decodes a redirect URL
func DecodeRedirectURL(encoded string) (string, error) {
	decoded, err := base64.URLEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("failed to decode redirect URL: %w", err)
	}
	return string(decoded), nil
}
