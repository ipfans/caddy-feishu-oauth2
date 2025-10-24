package feishu_oauth2

import (
	"fmt"
	"net/http"

	"go.uber.org/zap"
)

// ErrorHandler handles errors and renders appropriate responses
type ErrorHandler struct {
	logger       *zap.Logger
	defaultPage  string
	showDetails  bool // Whether to show error details to users
}

// NewErrorHandler creates a new ErrorHandler
func NewErrorHandler(logger *zap.Logger, defaultPage string, showDetails bool) *ErrorHandler {
	if logger == nil {
		logger = zap.NewNop()
	}

	if defaultPage == "" {
		defaultPage = "Authentication failed. Please try again."
	}

	return &ErrorHandler{
		logger:      logger,
		defaultPage: defaultPage,
		showDetails: showDetails,
	}
}

// HandleError logs and renders an error response
func (eh *ErrorHandler) HandleError(w http.ResponseWriter, r *http.Request, err error, statusCode int, userMessage string) {
	// Log the actual error
	eh.logger.Error("authentication error",
		zap.Error(err),
		zap.String("path", r.URL.Path),
		zap.String("remote_addr", r.RemoteAddr),
		zap.Int("status", statusCode),
	)

	// Determine what to show the user
	message := eh.defaultPage
	if userMessage != "" {
		message = userMessage
	}

	// If configured to show details, include the error
	if eh.showDetails && err != nil {
		message = fmt.Sprintf("%s\n\nError details: %v", message, err)
	}

	// Write response
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(statusCode)

	html := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Authentication Error</title>
    <style>
        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            max-width: 600px;
            margin: 100px auto;
            padding: 20px;
            text-align: center;
        }
        .error-container {
            background-color: #f8f9fa;
            border: 1px solid #dee2e6;
            border-radius: 8px;
            padding: 40px;
        }
        h1 {
            color: #dc3545;
            font-size: 24px;
            margin-bottom: 20px;
        }
        p {
            color: #6c757d;
            line-height: 1.6;
            white-space: pre-line;
        }
        .code {
            color: #495057;
            font-size: 14px;
            margin-top: 20px;
        }
    </style>
</head>
<body>
    <div class="error-container">
        <h1>Authentication Failed</h1>
        <p>%s</p>
        <div class="code">Error Code: %d</div>
    </div>
</body>
</html>`, message, statusCode)

	w.Write([]byte(html))
}

// HandleAuthenticationFailed handles authentication failure errors
func (eh *ErrorHandler) HandleAuthenticationFailed(w http.ResponseWriter, r *http.Request, err error) {
	eh.HandleError(w, r, err, http.StatusUnauthorized, "Authentication failed. Please try again.")
}

// HandleInvalidSession handles invalid session errors
func (eh *ErrorHandler) HandleInvalidSession(w http.ResponseWriter, r *http.Request, err error) {
	eh.HandleError(w, r, err, http.StatusUnauthorized, "Your session has expired. Please log in again.")
}

// HandleOAuthError handles OAuth2 flow errors
func (eh *ErrorHandler) HandleOAuthError(w http.ResponseWriter, r *http.Request, err error) {
	eh.HandleError(w, r, err, http.StatusBadRequest, "OAuth authentication failed. Please try again.")
}

// HandleConfigurationError handles configuration errors
func (eh *ErrorHandler) HandleConfigurationError(w http.ResponseWriter, r *http.Request, err error) {
	eh.HandleError(w, r, err, http.StatusInternalServerError, "Service configuration error. Please contact administrator.")
}

// HandleStorageError handles session storage errors
func (eh *ErrorHandler) HandleStorageError(w http.ResponseWriter, r *http.Request, err error) {
	eh.HandleError(w, r, err, http.StatusInternalServerError, "Session storage error. Please try again.")
}

// RedirectToAuthService redirects user to authentication service
func RedirectToAuthService(w http.ResponseWriter, r *http.Request, authServiceURL string, originalURL string) {
	redirectURL := fmt.Sprintf("%s?redirect=%s", authServiceURL, originalURL)
	http.Redirect(w, r, redirectURL, http.StatusFound)
}
