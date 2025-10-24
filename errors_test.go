package feishu_oauth2

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"
)

func TestNewErrorHandler(t *testing.T) {
	tests := []struct {
		name         string
		logger       *zap.Logger
		defaultPage  string
		showDetails  bool
		wantPage     string
	}{
		{
			name:         "with custom default page",
			logger:       zap.NewNop(),
			defaultPage:  "Custom error message",
			showDetails:  false,
			wantPage:     "Custom error message",
		},
		{
			name:         "with empty default page",
			logger:       zap.NewNop(),
			defaultPage:  "",
			showDetails:  false,
			wantPage:     "Authentication failed. Please try again.",
		},
		{
			name:         "with details enabled",
			logger:       zap.NewNop(),
			defaultPage:  "Error",
			showDetails:  true,
			wantPage:     "Error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			eh := NewErrorHandler(tt.logger, tt.defaultPage, tt.showDetails)
			if eh == nil {
				t.Fatal("NewErrorHandler() returned nil")
			}
			if eh.defaultPage != tt.wantPage {
				t.Errorf("defaultPage = %v, want %v", eh.defaultPage, tt.wantPage)
			}
			if eh.showDetails != tt.showDetails {
				t.Errorf("showDetails = %v, want %v", eh.showDetails, tt.showDetails)
			}
		})
	}
}

func TestNewErrorHandler_NilLogger(t *testing.T) {
	eh := NewErrorHandler(nil, "", false)
	if eh == nil {
		t.Fatal("NewErrorHandler() returned nil")
	}
	if eh.logger == nil {
		t.Error("Logger should not be nil (should use zap.NewNop())")
	}
}

func TestErrorHandler_HandleError(t *testing.T) {
	tests := []struct {
		name            string
		err             error
		statusCode      int
		userMessage     string
		showDetails     bool
		shouldContain   []string
		shouldNotContain []string
	}{
		{
			name:          "basic error without details",
			err:           fmt.Errorf("internal error"),
			statusCode:    http.StatusInternalServerError,
			userMessage:   "Something went wrong",
			showDetails:   false,
			shouldContain: []string{"Something went wrong", "500"},
			shouldNotContain: []string{"internal error"},
		},
		{
			name:          "basic error with details",
			err:           fmt.Errorf("internal error"),
			statusCode:    http.StatusInternalServerError,
			userMessage:   "Something went wrong",
			showDetails:   true,
			shouldContain: []string{"Something went wrong", "500", "internal error"},
			shouldNotContain: nil,
		},
		{
			name:          "error without user message",
			err:           fmt.Errorf("test error"),
			statusCode:    http.StatusBadRequest,
			userMessage:   "",
			showDetails:   false,
			shouldContain: []string{"Authentication failed. Please try again.", "400"},
			shouldNotContain: []string{"test error"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			eh := NewErrorHandler(zap.NewNop(), "", tt.showDetails)
			w := httptest.NewRecorder()
			req := httptest.NewRequest("GET", "/", nil)

			eh.HandleError(w, req, tt.err, tt.statusCode, tt.userMessage)

			// Check status code
			if w.Code != tt.statusCode {
				t.Errorf("Status code = %v, want %v", w.Code, tt.statusCode)
			}

			// Check content type
			contentType := w.Header().Get("Content-Type")
			if !strings.Contains(contentType, "text/html") {
				t.Errorf("Content-Type = %v, should contain text/html", contentType)
			}

			// Check response body
			body := w.Body.String()

			for _, str := range tt.shouldContain {
				if !strings.Contains(body, str) {
					t.Errorf("Response body should contain %q, got: %v", str, body)
				}
			}

			for _, str := range tt.shouldNotContain {
				if strings.Contains(body, str) {
					t.Errorf("Response body should not contain %q, got: %v", str, body)
				}
			}

			// Check HTML structure
			if !strings.Contains(body, "<!DOCTYPE html>") {
				t.Error("Response should be valid HTML")
			}
		})
	}
}

func TestErrorHandler_HandleAuthenticationFailed(t *testing.T) {
	eh := NewErrorHandler(zap.NewNop(), "", false)
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	err := fmt.Errorf("auth failed")

	eh.HandleAuthenticationFailed(w, req, err)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("Status code = %v, want %v", w.Code, http.StatusUnauthorized)
	}

	body := w.Body.String()
	if !strings.Contains(body, "Authentication failed") {
		t.Error("Response should contain 'Authentication failed'")
	}
}

func TestErrorHandler_HandleInvalidSession(t *testing.T) {
	eh := NewErrorHandler(zap.NewNop(), "", false)
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	err := fmt.Errorf("session invalid")

	eh.HandleInvalidSession(w, req, err)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("Status code = %v, want %v", w.Code, http.StatusUnauthorized)
	}

	body := w.Body.String()
	if !strings.Contains(body, "session has expired") {
		t.Error("Response should contain 'session has expired'")
	}
}

func TestErrorHandler_HandleOAuthError(t *testing.T) {
	eh := NewErrorHandler(zap.NewNop(), "", false)
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	err := fmt.Errorf("oauth failed")

	eh.HandleOAuthError(w, req, err)

	if w.Code != http.StatusBadRequest {
		t.Errorf("Status code = %v, want %v", w.Code, http.StatusBadRequest)
	}

	body := w.Body.String()
	if !strings.Contains(body, "OAuth authentication failed") {
		t.Error("Response should contain 'OAuth authentication failed'")
	}
}

func TestErrorHandler_HandleConfigurationError(t *testing.T) {
	eh := NewErrorHandler(zap.NewNop(), "", false)
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	err := fmt.Errorf("config error")

	eh.HandleConfigurationError(w, req, err)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("Status code = %v, want %v", w.Code, http.StatusInternalServerError)
	}

	body := w.Body.String()
	if !strings.Contains(body, "configuration error") {
		t.Error("Response should contain 'configuration error'")
	}
}

func TestErrorHandler_HandleStorageError(t *testing.T) {
	eh := NewErrorHandler(zap.NewNop(), "", false)
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	err := fmt.Errorf("storage error")

	eh.HandleStorageError(w, req, err)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("Status code = %v, want %v", w.Code, http.StatusInternalServerError)
	}

	body := w.Body.String()
	if !strings.Contains(body, "storage error") {
		t.Error("Response should contain 'storage error'")
	}
}

func TestRedirectToAuthService_Function(t *testing.T) {
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/protected", nil)

	authServiceURL := "https://auth.example.com"
	originalURL := "https://app.example.com/protected"

	RedirectToAuthService(w, req, authServiceURL, originalURL)

	// Check status code
	if w.Code != http.StatusFound {
		t.Errorf("Status code = %v, want %v", w.Code, http.StatusFound)
	}

	// Check Location header
	location := w.Header().Get("Location")
	if location == "" {
		t.Fatal("Location header not set")
	}

	// Should contain auth service URL and redirect parameter
	if !strings.Contains(location, authServiceURL) {
		t.Errorf("Location should contain auth service URL, got %v", location)
	}
	if !strings.Contains(location, "redirect=") {
		t.Errorf("Location should contain redirect parameter, got %v", location)
	}
}

func TestErrorHandler_HTMLOutput(t *testing.T) {
	eh := NewErrorHandler(zap.NewNop(), "Test error", false)
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)

	eh.HandleError(w, req, fmt.Errorf("test"), http.StatusBadRequest, "User message")

	body := w.Body.String()

	// Check for essential HTML elements
	requiredElements := []string{
		"<!DOCTYPE html>",
		"<html",
		"<head>",
		"<title>",
		"<body>",
		"<style>",
		"Authentication Failed",
		"User message",
		"400",
	}

	for _, element := range requiredElements {
		if !strings.Contains(body, element) {
			t.Errorf("HTML should contain %q", element)
		}
	}
}
