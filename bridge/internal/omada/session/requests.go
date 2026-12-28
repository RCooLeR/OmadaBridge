package session

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/RCooLeR/omada_exporter/internal/config"
	"github.com/rs/zerolog/log"
)

// makeRequest executes an HTTP request with the configured client.
func (c *Client) makeRequest(req *http.Request) (*http.Response, error) {
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("User-Agent", "omada_exporter")

	if token := c.currentWebToken(); token != "" {
		req.Header.Set("Csrf-Token", token)
	}

	resp, err := c.authRoot().httpClient.Do(req)
	if err != nil {
		return nil, redactError(err)
	}
	return resp, nil
}

// cloneRequest copies an HTTP request so it can be retried safely.
func cloneRequest(req *http.Request) (*http.Request, error) {
	cloned := req.Clone(req.Context())
	if req.Body == nil || req.Body == http.NoBody {
		return cloned, nil
	}
	if req.GetBody == nil {
		return nil, fmt.Errorf("request body is not replayable")
	}

	body, err := req.GetBody()
	if err != nil {
		return nil, err
	}
	cloned.Body = body
	return cloned, nil
}

// doLoggedInRequest performs a request using the current web session.
func (c *Client) doLoggedInRequest(req *http.Request) (*http.Response, error) {
	contextual, err := c.requestWithCurrentContext(req)
	if err != nil {
		return nil, err
	}
	cloned, err := cloneRequest(contextual)
	if err != nil {
		return nil, err
	}
	return c.makeRequest(cloned)
}

// requestWithCurrentContext refreshes session-scoped IDs immediately before a
// request is sent. A request can be built before another goroutine completes
// reauthentication, so replaying its original URL or body verbatim may keep
// using stale controller or site IDs.
func (c *Client) requestWithCurrentContext(req *http.Request) (*http.Request, error) {
	if req == nil || req.URL == nil {
		return nil, fmt.Errorf("request URL is nil")
	}

	omadaCID, siteID := c.ContextIDs()
	contextual := req.Clone(req.Context())
	rawPath := contextual.URL.EscapedPath()
	parts := strings.Split(rawPath, "/")
	cidIndex, apiStart := -1, -1
	for i := 0; i+1 < len(parts); i++ {
		switch {
		case parts[i] == "api" && parts[i+1] == "v2" && i > 0:
			cidIndex, apiStart = i-1, i+2
		case c.MSPMode() && parts[i] == "openapi" && (parts[i+1] == "v1" || parts[i+1] == "v2") && i+3 < len(parts) && parts[i+2] == "msp":
			// MSP-scoped endpoints (/openapi/v1/msp/{mspId}/...) carry the
			// controller ID one segment later; "msp" itself is not an ID.
			cidIndex, apiStart = i+3, i+4
		case parts[i] == "openapi" && (parts[i+1] == "v1" || parts[i+1] == "v2") && i+2 < len(parts):
			cidIndex, apiStart = i+2, i+3
		}
	}
	if cidIndex >= 0 && omadaCID != "" {
		parts[cidIndex] = url.PathEscape(omadaCID)
	}
	if siteID != "" {
		for i := apiStart; i >= 0 && i+2 < len(parts); i++ {
			if parts[i] == "sites" {
				parts[i+1] = url.PathEscape(siteID)
				break
			}
		}
	}
	escapedPath := strings.Join(parts, "/")
	unescapedPath, err := url.PathUnescape(escapedPath)
	if err != nil {
		return nil, fmt.Errorf("unescape refreshed request path: %w", err)
	}
	contextual.URL.Path = unescapedPath
	if (&url.URL{Path: unescapedPath}).EscapedPath() != escapedPath {
		contextual.URL.RawPath = escapedPath
	} else {
		contextual.URL.RawPath = ""
	}

	if contextual.Method == http.MethodPost && strings.HasSuffix(contextual.URL.Path, "/api/v2/sites/alert-count") {
		body, err := json.Marshal(struct {
			SiteIDs []string `json:"siteIds"`
		}{SiteIDs: []string{siteID}})
		if err != nil {
			return nil, fmt.Errorf("encode refreshed alert request: %w", err)
		}
		contextual.Body = io.NopCloser(bytes.NewReader(body))
		contextual.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(body)), nil
		}
		contextual.ContentLength = int64(len(body))
	}

	return contextual, nil
}

// ensureLoggedIn makes sure the web session is authenticated.
func (c *Client) ensureLoggedIn() error {
	if c.authParent != nil {
		return c.authParent.ensureLoggedIn()
	}
	// Only one goroutine should check/login at a time. Without singleflight,
	// a Prometheus scrape that touches several web API collectors can trigger
	// several identical login attempts when the session expires.
	_, err, _ := c.webAuthGroup.Do("web-auth", func() (any, error) {
		unlock := c.webAuthTransition.lock()
		defer unlock()

		loggedIn, err := c.IsLoggedIn()
		if err != nil {
			return nil, err
		}
		if !loggedIn {
			log.Info().Str("user", c.Config.Username).Msg("not logged in, logging in")
			omadaCID, _ := c.ContextIDs()
			if err := c.login(omadaCID); err != nil || c.currentWebToken() == "" {
				log.Error().Err(err).Msg("failed to login")
				return nil, err
			}
		}
		return nil, nil
	})
	return err
}

// ensureLoggedInCtx waits for web session authentication while honoring ctx cancellation.
func (c *Client) ensureLoggedInCtx(ctx context.Context) error {
	if c.authParent != nil {
		return c.authParent.ensureLoggedInCtx(ctx)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ch := c.webAuthGroup.DoChan("web-auth", func() (any, error) {
		unlock, err := c.webAuthTransition.lockControlContext(ctx)
		if err != nil {
			return nil, err
		}
		defer unlock()

		loggedIn, err := c.isLoggedInCtx(ctx)
		if err != nil {
			return nil, err
		}
		if !loggedIn {
			log.Info().Str("user", c.Config.Username).Msg("not logged in, logging in")
			omadaCID, _ := c.ContextIDs()
			if err := c.loginCtx(ctx, omadaCID); err != nil || c.currentWebToken() == "" {
				log.Error().Err(err).Msg("failed to login")
				return nil, err
			}
		}
		return nil, nil
	})
	select {
	case <-ctx.Done():
		return ctx.Err()
	case res := <-ch:
		return res.Err
	}
}

// reauthenticateWebSession refreshes the web session after authentication expires.
func (c *Client) reauthenticateWebSession() error {
	return c.reauthenticateWebSessionFor("", true)
}

func (c *Client) reauthenticateWebSessionFor(failedToken string, definitiveAuth bool) error {
	if c.authParent != nil {
		return c.authParent.reauthenticateForTarget(webAuthKind, failedToken, definitiveAuth)
	}
	if c.mspMode {
		return c.reauthenticateMSPWebSessionFor(failedToken, definitiveAuth)
	}
	// Reauthentication also refreshes controller/site context because some
	// Omada controllers issue session-scoped IDs. The cache is cleared after a
	// successful refresh so callers do not keep serving data fetched with the
	// old session context.
	_, err, _ := c.webAuthGroup.Do("web-reauth", func() (any, error) {
		unlock := c.webAuthTransition.lock()
		defer unlock()

		omadaCID, err := c.getCid()
		if err != nil {
			return nil, err
		}
		if err := c.login(omadaCID); err != nil {
			return nil, err
		}

		siteID, err := c.getSiteIdFromCurrentSessionForCID(c.Config.Site, omadaCID)
		if err != nil {
			return nil, err
		}
		c.SetContextIDs(omadaCID, *siteID)
		c.invalidateRequestCache()
		return nil, nil
	})
	return err
}

// MakeLoggedInRequest performs a web API request and retries after reauthentication when needed.
func (c *Client) MakeLoggedInRequest(req *http.Request) (*http.Response, error) {
	resp, apiFailed, err := c.makeLoggedInRequest(req)
	c.recordOutcomeResult(err != nil || apiFailed)
	return resp, err
}

func (c *Client) makeLoggedInRequest(req *http.Request) (*http.Response, bool, error) {
	if err := c.ensureLoggedIn(); err != nil {
		return nil, true, err
	}
	log.Info().Str("url", redactURLString(req.URL.String())).Msg("MakeLoggedInRequest")

	usedToken := c.currentWebToken()
	resp, err := c.doLoggedInRequest(req)
	if err != nil {
		return nil, true, err
	}

	inspection, err := inspectWebAPIResponse(resp)
	if err != nil {
		_ = resp.Body.Close()
		return nil, true, err
	}
	if !inspection.authFailed {
		return resp, inspection.apiFailed, nil
	}

	// Omada sometimes returns a JSON auth error with HTTP 200. We inspect the
	// body, close the failed response, refresh the session, and replay the
	// request once with current session-scoped IDs.
	_ = resp.Body.Close()
	log.Warn().Msg("web session expired during request, re-authenticating")
	if err := c.reauthenticateWebSessionFor(usedToken, inspection.definitiveAuth); err != nil {
		return nil, true, err
	}

	resp, err = c.doLoggedInRequest(req)
	if err != nil {
		return nil, true, err
	}
	inspection, err = inspectWebAPIResponse(resp)
	if err != nil {
		_ = resp.Body.Close()
		return nil, true, err
	}
	if inspection.authFailed {
		_ = resp.Body.Close()
		return nil, true, fmt.Errorf("request remained unauthorized after re-authentication")
	}

	return resp, inspection.apiFailed, nil
}

// doOpenAPIRequest performs a request using the current Open API token.
func (c *Client) doOpenAPIRequest(req *http.Request) (*http.Response, error) {
	contextual, err := c.requestWithCurrentContext(req)
	if err != nil {
		return nil, err
	}
	cloned, err := cloneRequest(contextual)
	if err != nil {
		return nil, err
	}

	cloned.Header.Set("Accept", "application/json")
	cloned.Header.Set("X-Requested-With", "XMLHttpRequest")
	cloned.Header.Set("User-Agent", "omada_exporter")
	if c.OpenAPIAuthMode == config.OpenAPIAuthWebSession {
		cloned.Header.Set("Csrf-Token", c.currentWebToken())
		cloned.Header.Set("Omada-Request-Source", "web-local")
	} else {
		cloned.Header.Set("Authorization", "AccessToken="+c.currentOpenAPIAccessToken())
	}

	resp, err := c.authRoot().httpClient.Do(cloned)
	if err != nil {
		return nil, redactError(err)
	}
	return resp, nil
}

// ensureOpenAPIAccessToken makes sure the Open API token is available.
func (c *Client) ensureOpenAPIAccessToken() error {
	if c.authParent != nil {
		return c.authParent.ensureOpenAPIAccessToken()
	}
	switch c.OpenAPIAuthMode {
	case config.OpenAPIAuthWebSession:
		return c.ensureLoggedIn()
	case config.OpenAPIAuthDisabled:
		return fmt.Errorf("OpenAPI authentication is disabled or unavailable")
	case config.OpenAPIAuthClientCredentials, "":
	default:
		return fmt.Errorf("unsupported OpenAPI auth mode %q", c.OpenAPIAuthMode)
	}

	// The Open API uses access/refresh tokens instead of the web CSRF token.
	// The refresh/login work is deduplicated for the same reason as web login:
	// a single scrape can need several Open API collectors at the same time.
	_, err, _ := c.openAPIAuthGroup.Do("openapi-auth", func() (any, error) {
		unlock := c.openAuthTransition.lock()
		defer unlock()

		accessToken, refreshToken, expiresAt := c.currentOpenAPITokenState()
		now := time.Now()
		if now.After(expiresAt) && refreshToken != "" {
			if err := c.refreshOpenAPIToken(); err != nil {
				log.Warn().Err(err).Msg("failed to refresh OpenAPI token, requesting a new one")
				c.clearOpenAPITokens()
			}
		}

		accessToken, _, expiresAt = c.currentOpenAPITokenState()
		if expiresAt.IsZero() || time.Now().After(expiresAt) || accessToken == "" {
			omadaCID, _ := c.ContextIDs()
			return nil, c.loginOpenAPI(omadaCID)
		}

		return nil, nil
	})
	return err
}

// reauthenticateOpenAPISession refreshes the Open API session after authentication expires.
func (c *Client) reauthenticateOpenAPISession() error {
	return c.reauthenticateOpenAPISessionFor("", true)
}

func (c *Client) reauthenticateOpenAPISessionFor(failedToken string, definitiveAuth bool) error {
	if c.OpenAPIAuthMode == config.OpenAPIAuthWebSession {
		return c.reauthenticateWebSessionFor(failedToken, definitiveAuth)
	}
	if c.OpenAPIAuthMode == config.OpenAPIAuthDisabled {
		return fmt.Errorf("OpenAPI authentication is disabled or unavailable")
	}
	if c.authParent != nil {
		return c.authParent.reauthenticateForTarget(openAPIAuthKind, failedToken, definitiveAuth)
	}
	if c.mspMode {
		return c.reauthenticateMSPOpenAPISession(failedToken, definitiveAuth)
	}

	_, err, _ := c.openAPIAuthGroup.Do("openapi-reauth", func() (any, error) {
		unlock := c.openAuthTransition.lock()
		defer unlock()

		omadaCID, err := c.getCid()
		if err != nil {
			return nil, err
		}

		c.clearOpenAPITokens()
		if err := c.loginOpenAPI(omadaCID); err != nil {
			return nil, err
		}
		c.setControllerID(omadaCID)
		c.invalidateRequestCache()
		return nil, nil
	})
	return err
}

// MakeOpenApiRequest performs an Open API request and retries after reauthentication when needed.
func (c *Client) MakeOpenApiRequest(req *http.Request) (*http.Response, error) {
	resp, apiFailed, err := c.makeOpenAPIRequest(req)
	c.recordOutcomeResult(err != nil || apiFailed)
	return resp, err
}

func (c *Client) makeOpenAPIRequest(req *http.Request) (*http.Response, bool, error) {
	if err := c.ensureOpenAPIAccessToken(); err != nil {
		return nil, true, err
	}

	usedToken := c.currentOpenAPIAccessToken()
	if c.OpenAPIAuthMode == config.OpenAPIAuthWebSession {
		usedToken = c.currentWebToken()
	}
	resp, err := c.doOpenAPIRequest(req)
	if err != nil {
		return nil, true, err
	}

	inspection, err := inspectOpenAPIResponse(resp)
	if err != nil {
		_ = resp.Body.Close()
		return nil, true, err
	}
	if !inspection.authFailed {
		return resp, inspection.apiFailed, nil
	}

	_ = resp.Body.Close()
	log.Warn().Msg("OpenAPI token expired during request, re-authenticating")
	if err := c.reauthenticateOpenAPISessionFor(usedToken, inspection.definitiveAuth); err != nil {
		return nil, true, err
	}

	resp, err = c.doOpenAPIRequest(req)
	if err != nil {
		return nil, true, err
	}
	inspection, err = inspectOpenAPIResponse(resp)
	if err != nil {
		_ = resp.Body.Close()
		return nil, true, err
	}
	if inspection.authFailed {
		_ = resp.Body.Close()
		return nil, true, fmt.Errorf("request remained unauthorized after re-authentication")
	}

	return resp, inspection.apiFailed, nil
}
