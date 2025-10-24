package feishu_oauth2

import (
	"context"
	"fmt"
	"net/http"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

// SSOCoordinator coordinates SSO between auth service and protected services
type SSOCoordinator struct {
	mode             ServiceMode
	oauthClient      *OAuthClient
	sessionManager   *SessionManager
	storage          SessionStorage
	redirectManager  *RedirectManager
	stateManager     *StateManager
	sessionValidator *SessionValidator
	errorHandler     *ErrorHandler
	callbackURL      string
	logger           *zap.Logger
}

// NewSSOCoordinator creates a new SSO coordinator
func NewSSOCoordinator(
	mode ServiceMode,
	oauthClient *OAuthClient,
	sessionManager *SessionManager,
	storage SessionStorage,
	redirectManager *RedirectManager,
	stateManager *StateManager,
	sessionValidator *SessionValidator,
	errorHandler *ErrorHandler,
	callbackURL string,
	logger *zap.Logger,
) *SSOCoordinator {
	if logger == nil {
		logger = zap.NewNop()
	}

	return &SSOCoordinator{
		mode:             mode,
		oauthClient:      oauthClient,
		sessionManager:   sessionManager,
		storage:          storage,
		redirectManager:  redirectManager,
		stateManager:     stateManager,
		sessionValidator: sessionValidator,
		errorHandler:     errorHandler,
		callbackURL:      callbackURL,
		logger:           logger,
	}
}

// HandleRequest handles an HTTP request based on the service mode
func (sso *SSOCoordinator) HandleRequest(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	switch sso.mode {
	case ModeAuthService:
		return sso.handleAuthService(w, r, next)
	case ModeProtectedService:
		return sso.handleProtectedService(w, r, next)
	default:
		return fmt.Errorf("unknown service mode: %s", sso.mode)
	}
}

// handleAuthService handles requests for the authentication service
func (sso *SSOCoordinator) handleAuthService(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	// Check if this is a callback from Feishu
	if r.URL.Path == "/oauth2/callback" || r.URL.Query().Get("code") != "" {
		return sso.handleOAuthCallback(w, r)
	}

	// Check if this is a logout request
	if r.URL.Path == "/logout" {
		return sso.handleLogout(w, r)
	}

	// Check if user already has a session
	session, err := sso.storage.GetSession(r.Context(), r)
	if err == nil && session != nil && session.IsValid() {
		// User already authenticated, redirect to original URL or default
		RedirectToOriginalURL(w, r, "/")
		return nil
	}

	// No valid session, start OAuth flow
	return sso.initiateOAuthFlow(w, r)
}

// handleProtectedService handles requests for protected services
func (sso *SSOCoordinator) handleProtectedService(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	// Check if path requires protection
	if !sso.sessionValidator.IsPathProtected(r.URL.Path) {
		// Path not protected, allow through
		return next.ServeHTTP(w, r)
	}

	// Validate session
	enrichedReq, session, err := sso.sessionValidator.ValidateAndEnrich(r.Context(), r)
	if err != nil {
		// No valid session, redirect to auth service
		sso.logger.Debug("no valid session, redirecting to auth service",
			zap.Error(err),
			zap.String("path", r.URL.Path),
		)
		sso.redirectManager.RedirectToAuthService(w, r)
		return nil
	}

	sso.logger.Debug("request authenticated",
		zap.String("user_id", session.UserID),
		zap.String("path", r.URL.Path),
	)

	// Continue with authenticated request
	return next.ServeHTTP(w, enrichedReq)
}

// initiateOAuthFlow starts the OAuth2 authorization flow
func (sso *SSOCoordinator) initiateOAuthFlow(w http.ResponseWriter, r *http.Request) error {
	// Get redirect URL from query parameter
	redirectURL, err := GetRedirectURL(r)
	if err != nil || redirectURL == "" {
		redirectURL = "/"
	}

	// Generate state parameter with redirect URL
	state, err := sso.stateManager.GenerateState(redirectURL)
	if err != nil {
		sso.logger.Error("failed to generate state", zap.Error(err))
		sso.errorHandler.HandleOAuthError(w, r, err)
		return err
	}

	// Get Feishu authorization URL
	authURL, err := sso.oauthClient.GetAuthorizationURL(state)
	if err != nil {
		sso.logger.Error("failed to get authorization URL", zap.Error(err))
		sso.errorHandler.HandleOAuthError(w, r, err)
		return err
	}

	sso.logger.Debug("redirecting to Feishu authorization",
		zap.String("redirect_url", redirectURL),
	)

	http.Redirect(w, r, authURL, http.StatusFound)
	return nil
}

// handleOAuthCallback handles the OAuth2 callback from Feishu
func (sso *SSOCoordinator) handleOAuthCallback(w http.ResponseWriter, r *http.Request) error {
	// Get authorization code and state
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")

	if code == "" {
		err := fmt.Errorf("no authorization code received")
		sso.logger.Error("OAuth callback error", zap.Error(err))
		sso.errorHandler.HandleOAuthError(w, r, err)
		return err
	}

	// Get redirect URL from query parameter (fallback)
	redirectURL, _ := GetRedirectURL(r)
	if redirectURL == "" {
		redirectURL = "/"
	}

	// Verify state if provided
	if state != "" {
		valid, err := sso.stateManager.VerifyState(state, redirectURL)
		if err != nil || !valid {
			sso.logger.Error("invalid state parameter",
				zap.Error(err),
				zap.Bool("valid", valid),
			)
			sso.errorHandler.HandleOAuthError(w, r, fmt.Errorf("invalid state parameter"))
			return fmt.Errorf("invalid state parameter")
		}
	}

	// Complete OAuth flow: exchange code for token and get user info
	userInfo, tokenResp, err := sso.oauthClient.CompleteOAuthFlow(r.Context(), code)
	if err != nil {
		sso.logger.Error("failed to complete OAuth flow", zap.Error(err))
		sso.errorHandler.HandleOAuthError(w, r, err)
		return err
	}

	// Create session
	session, err := sso.sessionManager.CreateSession(
		userInfo.Data.UserID,
		userInfo.Data.Name,
		userInfo.Data.Email,
		userInfo.Data.AvatarURL,
		tokenResp.Data.AccessToken,
		tokenResp.Data.RefreshToken,
	)
	if err != nil {
		sso.logger.Error("failed to create session", zap.Error(err))
		sso.errorHandler.HandleAuthenticationFailed(w, r, err)
		return err
	}

	// Save session to storage
	if err := sso.storage.SaveSession(r.Context(), session, w); err != nil {
		sso.logger.Error("failed to save session", zap.Error(err))
		sso.errorHandler.HandleStorageError(w, r, err)
		return err
	}

	sso.logger.Info("user authenticated successfully",
		zap.String("user_id", session.UserID),
		zap.String("email", session.Email),
	)

	// Redirect to original URL
	RedirectToOriginalURL(w, r, redirectURL)
	return nil
}

// handleLogout handles logout requests
func (sso *SSOCoordinator) handleLogout(w http.ResponseWriter, r *http.Request) error {
	// Try to get session to get session ID
	session, err := sso.storage.GetSession(r.Context(), r)
	sessionID := ""
	if err == nil && session != nil {
		sessionID = session.ID
		sso.logger.Info("user logging out",
			zap.String("user_id", session.UserID),
			zap.String("session_id", sessionID),
		)
	}

	// Delete session from storage
	if err := sso.storage.DeleteSession(r.Context(), sessionID, w); err != nil {
		sso.logger.Error("failed to delete session", zap.Error(err))
	}

	// Redirect to home or logout confirmation page
	http.Redirect(w, r, "/?logged_out=1", http.StatusFound)
	return nil
}

// RefreshSession refreshes an expired session using refresh token
func (sso *SSOCoordinator) RefreshSession(ctx context.Context, session *Session) (*Session, error) {
	if session.RefreshToken == "" {
		return nil, fmt.Errorf("no refresh token available")
	}

	// Refresh access token
	tokenResp, err := sso.oauthClient.RefreshAccessToken(ctx, session.RefreshToken)
	if err != nil {
		return nil, fmt.Errorf("failed to refresh token: %w", err)
	}

	// Update session with new tokens
	session.AccessToken = tokenResp.Data.AccessToken
	session.RefreshToken = tokenResp.Data.RefreshToken
	sso.sessionManager.RenewSession(session)

	sso.logger.Debug("session refreshed",
		zap.String("user_id", session.UserID),
		zap.String("session_id", session.ID),
	)

	return session, nil
}
