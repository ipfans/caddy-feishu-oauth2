package feishu_oauth2

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"go.uber.org/zap"
)

const (
	// Feishu OAuth2 endpoints
	feishuAuthURL       = "https://open.feishu.cn/open-apis/authen/v1/authorize"
	feishuTokenURL      = "https://open.feishu.cn/open-apis/authen/v1/access_token"
	feishuUserInfoURL   = "https://open.feishu.cn/open-apis/authen/v1/user_info"
	feishuRefreshURL    = "https://open.feishu.cn/open-apis/authen/v1/refresh_access_token"
)

// OAuthClient handles OAuth2 flow with Feishu
type OAuthClient struct {
	appID       string
	appSecret   string
	callbackURL string
	httpClient  *http.Client
	logger      *zap.Logger
}

// NewOAuthClient creates a new OAuth client
func NewOAuthClient(appID, appSecret, callbackURL string, logger *zap.Logger) *OAuthClient {
	if logger == nil {
		logger = zap.NewNop()
	}

	return &OAuthClient{
		appID:       appID,
		appSecret:   appSecret,
		callbackURL: callbackURL,
		httpClient:  &http.Client{},
		logger:      logger,
	}
}

// GetAuthorizationURL generates the Feishu authorization URL
func (oc *OAuthClient) GetAuthorizationURL(state string) (string, error) {
	params := url.Values{}
	params.Set("app_id", oc.appID)
	params.Set("redirect_uri", oc.callbackURL)
	params.Set("state", state)

	authURL := fmt.Sprintf("%s?%s", feishuAuthURL, params.Encode())
	return authURL, nil
}

// TokenResponse represents the response from token exchange
type TokenResponse struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data struct {
		AccessToken      string `json:"access_token"`
		RefreshToken     string `json:"refresh_token"`
		ExpiresIn        int    `json:"expires_in"`
		TokenType        string `json:"token_type"`
		RefreshExpiresIn int    `json:"refresh_expires_in"`
	} `json:"data"`
}

// ExchangeCodeForToken exchanges authorization code for access token
func (oc *OAuthClient) ExchangeCodeForToken(ctx context.Context, code string) (*TokenResponse, error) {
	requestBody := map[string]interface{}{
		"grant_type": "authorization_code",
		"code":       code,
	}

	jsonData, err := json.Marshal(requestBody)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", feishuTokenURL, bytes.NewBuffer(jsonData))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", fmt.Sprintf("Basic %s", oc.appID))

	// Add app credentials
	q := req.URL.Query()
	q.Set("app_id", oc.appID)
	q.Set("app_secret", oc.appSecret)
	req.URL.RawQuery = q.Encode()

	resp, err := oc.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to send request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	var tokenResp TokenResponse
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	if tokenResp.Code != 0 {
		return nil, fmt.Errorf("token exchange failed: %s (code: %d)", tokenResp.Msg, tokenResp.Code)
	}

	oc.logger.Debug("token exchange successful",
		zap.String("token_type", tokenResp.Data.TokenType),
		zap.Int("expires_in", tokenResp.Data.ExpiresIn),
	)

	return &tokenResp, nil
}

// UserInfoResponse represents the user info response from Feishu
type UserInfoResponse struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data struct {
		Name        string `json:"name"`
		EnName      string `json:"en_name"`
		AvatarURL   string `json:"avatar_url"`
		Email       string `json:"email"`
		Mobile      string `json:"mobile"`
		UserID      string `json:"user_id"`
		OpenID      string `json:"open_id"`
		UnionID     string `json:"union_id"`
		TenantKey   string `json:"tenant_key"`
	} `json:"data"`
}

// GetUserInfo retrieves user information using access token
func (oc *OAuthClient) GetUserInfo(ctx context.Context, accessToken string) (*UserInfoResponse, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", feishuUserInfoURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", accessToken))

	resp, err := oc.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to send request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	var userInfoResp UserInfoResponse
	if err := json.Unmarshal(body, &userInfoResp); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	if userInfoResp.Code != 0 {
		return nil, fmt.Errorf("get user info failed: %s (code: %d)", userInfoResp.Msg, userInfoResp.Code)
	}

	oc.logger.Debug("user info retrieved",
		zap.String("user_id", userInfoResp.Data.UserID),
		zap.String("name", userInfoResp.Data.Name),
		zap.String("email", userInfoResp.Data.Email),
	)

	return &userInfoResp, nil
}

// RefreshAccessToken refreshes an access token using refresh token
func (oc *OAuthClient) RefreshAccessToken(ctx context.Context, refreshToken string) (*TokenResponse, error) {
	requestBody := map[string]interface{}{
		"grant_type":    "refresh_token",
		"refresh_token": refreshToken,
		"app_id":        oc.appID,
		"app_secret":    oc.appSecret,
	}

	jsonData, err := json.Marshal(requestBody)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", feishuRefreshURL, bytes.NewBuffer(jsonData))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")

	resp, err := oc.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to send request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	var tokenResp TokenResponse
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	if tokenResp.Code != 0 {
		return nil, fmt.Errorf("token refresh failed: %s (code: %d)", tokenResp.Msg, tokenResp.Code)
	}

	oc.logger.Debug("token refresh successful")

	return &tokenResp, nil
}

// CompleteOAuthFlow completes the full OAuth flow: exchange code for token and get user info
func (oc *OAuthClient) CompleteOAuthFlow(ctx context.Context, code string) (*UserInfoResponse, *TokenResponse, error) {
	// Exchange code for token
	tokenResp, err := oc.ExchangeCodeForToken(ctx, code)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to exchange code: %w", err)
	}

	// Get user info
	userInfo, err := oc.GetUserInfo(ctx, tokenResp.Data.AccessToken)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get user info: %w", err)
	}

	return userInfo, tokenResp, nil
}
