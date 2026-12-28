package session

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/RCooLeR/omada_exporter/internal/config"
	"github.com/RCooLeR/omada_exporter/internal/testsupport/mspfake"
)

func mspTestConfig(fake *mspfake.Controller) *config.Config {
	return &config.Config{
		Host:       fake.URL(),
		Username:   fake.Username,
		Password:   fake.Password,
		ClientId:   fake.ClientID,
		SecretId:   fake.ClientSecret,
		SystemType: config.SystemTypeAuto,
		Site:       "Default",
		Timeout:    5,
	}
}

func withMSPReauthInterval(t *testing.T, interval time.Duration) {
	t.Helper()
	previous := mspReauthMinInterval
	mspReauthMinInterval = interval
	t.Cleanup(func() { mspReauthMinInterval = previous })
}

func isAuthRequest(r mspfake.Request) bool {
	return r.Path == "/openapi/authorize/token" || strings.HasSuffix(r.Path, "/api/v2/login") || strings.HasSuffix(r.Path, "/api/v2/loginStatus")
}

// assertAuthUsesMSPID checks the core MSP rule: authenticate with the MSP ID,
// and put the customer ID where the controller ID goes in data requests.
func assertAuthUsesMSPID(t *testing.T, requests []mspfake.Request, mspID string) {
	t.Helper()
	for _, r := range requests {
		switch {
		case r.Path == "/openapi/authorize/token":
			if strings.Contains(r.Query, "client_credentials") && !strings.Contains(r.Body, `"omadacId":"`+mspID+`"`) {
				t.Errorf("token request body %s does not use the MSP ID", r.Body)
			}
		case isAuthRequest(r):
			if !strings.HasPrefix(r.Path, "/"+mspID+"/") {
				t.Errorf("auth request %s %s does not use the MSP ID", r.Method, r.Path)
			}
		}
	}
}

func dataRequestsFor(requests []mspfake.Request, id string) int {
	count := 0
	for _, r := range requests {
		if isAuthRequest(r) || r.Path == "/api/info" {
			continue
		}
		if strings.HasPrefix(r.Path, "/"+id+"/") || strings.HasPrefix(r.Path, "/openapi/v1/"+id+"/") || strings.HasPrefix(r.Path, "/openapi/v2/"+id+"/") {
			count++
		}
	}
	return count
}

func TestConfigureDetectsMSPModeAndAuthenticatesWithMSPID(t *testing.T) {
	fake := mspfake.New(t)
	client, err := Configure(mspTestConfig(fake))
	if err != nil {
		t.Fatalf("Configure: %v", err)
	}
	if !client.MSPMode() || client.MSPID() != "msp-1" {
		t.Fatalf("MSPMode=%v MSPID=%q", client.MSPMode(), client.MSPID())
	}
	if client.ControllerKind != config.SystemTypeMSP || client.OpenAPIAuthMode != config.OpenAPIAuthClientCredentials {
		t.Fatalf("kind=%q openapi=%q", client.ControllerKind, client.OpenAPIAuthMode)
	}
	if cid, site := client.ContextIDs(); cid != "msp-1" || site != "" {
		t.Fatalf("root context = (%q, %q)", cid, site)
	}
	requests := fake.Requests()
	assertAuthUsesMSPID(t, requests, "msp-1")
	for _, r := range requests {
		if r.Path == "/msp-1/api/v2/users/current" {
			t.Fatal("MSP startup must not resolve a site through /{mspId}/api/v2/users/current")
		}
	}
	if web, open := fake.Logins(); web != 1 || open != 1 {
		t.Fatalf("logins web=%d openapi=%d, want 1/1", web, open)
	}
}

func TestConfigureForcedMSPWithoutControllerFlag(t *testing.T) {
	fake := mspfake.New(t)
	fake.SetReportMSPMode(false)
	conf := mspTestConfig(fake)
	conf.SystemType = config.SystemTypeMSP
	client, err := Configure(conf)
	if err != nil {
		t.Fatalf("Configure: %v", err)
	}
	if !client.MSPMode() {
		t.Fatal("OMADA_SYSTEM_TYPE=msp must force MSP mode")
	}
}

func TestConfigureMSPFailsClearlyWithoutOpenAPIClientCredentials(t *testing.T) {
	cases := map[string]func(*config.Config){
		"no client id":        func(c *config.Config) { c.ClientId = "" },
		"no secret":           func(c *config.Config) { c.SecretId = "" },
		"openapi disabled":    func(c *config.Config) { c.OpenAPIAuth = config.OpenAPIAuthDisabled },
		"openapi web session": func(c *config.Config) { c.OpenAPIAuth = config.OpenAPIAuthWebSession },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			fake := mspfake.New(t)
			conf := mspTestConfig(fake)
			mutate(conf)
			_, err := Configure(conf)
			if err == nil || !strings.Contains(err.Error(), "MSP mode requires") {
				t.Fatalf("Configure error = %v, want an MSP requirement error", err)
			}
		})
	}
}

func TestConfigureMSPWithCustomerLevelAppIsRejected(t *testing.T) {
	fake := mspfake.New(t)
	conf := mspTestConfig(fake)
	conf.SecretId = "wrong"
	_, err := Configure(conf)
	if err == nil || !strings.Contains(err.Error(), "-44106") || !strings.Contains(err.Error(), "MSP level") {
		t.Fatalf("Configure error = %v, want -44106 with an MSP-level hint", err)
	}
}

func TestTargetViewUsesCustomerPathAndSharedMSPAuth(t *testing.T) {
	withMSPReauthInterval(t, 0)
	fake := mspfake.New(t)
	root, err := Configure(mspTestConfig(fake))
	if err != nil {
		t.Fatal(err)
	}
	view, err := root.ForTarget("cust-a", "site-a2", "Branch")
	if err != nil {
		t.Fatal(err)
	}
	if view.Settings().Site != "Branch" || root.Settings().Site != "Default" {
		t.Fatalf("view site %q root site %q", view.Settings().Site, root.Settings().Site)
	}

	webGet := func() {
		t.Helper()
		siteID, err := view.getSiteId("Branch")
		if err != nil {
			t.Fatalf("web request: %v", err)
		}
		if *siteID != "site-a2" {
			t.Fatalf("site = %q", *siteID)
		}
	}
	openGet := func() {
		t.Helper()
		cid, siteID := view.ContextIDs()
		req, _ := http.NewRequest("GET", fmt.Sprintf("%s/openapi/v1/%s/sites/%s/devices", fake.URL(), cid, siteID), nil)
		resp, err := view.MakeOpenApiRequest(req)
		if err != nil {
			t.Fatalf("openapi request: %v", err)
		}
		body, err := ReadResponseBody(resp, "devices")
		resp.Body.Close()
		if err != nil || ValidateAPIResponse(body, "devices") != nil {
			t.Fatalf("openapi response: %v %s", err, body)
		}
	}

	webGet()
	openGet()
	fake.ExpireWebSessions()
	fake.ExpireAccessTokens()
	webGet()
	openGet()

	requests := fake.Requests()
	assertAuthUsesMSPID(t, requests, "msp-1")
	if dataRequestsFor(requests, "msp-1") != 0 {
		t.Fatal("data requests must never use the MSP ID")
	}
	// 2 web + 2 OpenAPI calls; the OpenAPI call after token expiry is rejected
	// once (-44112) and replayed after the MSP re-login, again with cust-a.
	if dataRequestsFor(requests, "cust-a") != 5 {
		t.Fatalf("customer data requests = %d, want 5", dataRequestsFor(requests, "cust-a"))
	}
	if web, open := fake.Logins(); web != 2 || open != 2 {
		t.Fatalf("logins web=%d openapi=%d, want 2/2 (startup + one re-login each)", web, open)
	}
	if cid, site := view.ContextIDs(); cid != "cust-a" || site != "site-a2" {
		t.Fatalf("view context changed to (%q, %q)", cid, site)
	}
	if cid, site := root.ContextIDs(); cid != "msp-1" || site != "" {
		t.Fatalf("root context changed to (%q, %q)", cid, site)
	}
	if ok, failed := view.RequestStats(); ok != 4 || failed != 0 {
		t.Fatalf("request stats ok=%d failed=%d", ok, failed)
	}
}

func TestTargetViewAlertBodyUsesViewSite(t *testing.T) {
	fake := mspfake.New(t)
	root, err := Configure(mspTestConfig(fake))
	if err != nil {
		t.Fatal(err)
	}
	view, _ := root.ForTarget("cust-b", "site-b1", "Default")
	req, _ := http.NewRequest("POST", fake.URL()+"/cust-b/api/v2/sites/alert-count", strings.NewReader(`{"siteIds":["stale"]}`))
	resp, err := view.MakeLoggedInRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := ReadResponseBody(resp, "alert")
	resp.Body.Close()
	if err := ValidateAPIResponse(body, "alert"); err != nil {
		t.Fatalf("alert-count: %v", err)
	}
	last := fake.Requests()[len(fake.Requests())-1]
	if last.Path != "/cust-b/api/v2/sites/alert-count" || !strings.Contains(last.Body, "site-b1") {
		t.Fatalf("alert request %s %s", last.Path, last.Body)
	}
}

func TestFailingCustomerCannotThrashSharedCredentials(t *testing.T) {
	fake := mspfake.New(t)
	root, err := Configure(mspTestConfig(fake))
	if err != nil {
		t.Fatal(err)
	}
	fake.SetForbidden("cust-b", true)
	bad, _ := root.ForTarget("cust-b", "site-b1", "Default")
	good, _ := root.ForTarget("cust-a", "site-a1", "Default")
	request := func(view *Client, cid, site string) error {
		req, _ := http.NewRequest("GET", fmt.Sprintf("%s/openapi/v1/%s/sites/%s/clients", fake.URL(), cid, site), nil)
		resp, err := view.MakeOpenApiRequest(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		body, err := ReadResponseBody(resp, "clients")
		if err != nil {
			return err
		}
		return ValidateAPIResponse(body, "clients")
	}
	for range 5 {
		if err := request(bad, "cust-b", "site-b1"); err == nil {
			t.Fatal("forbidden customer request succeeded")
		}
		if err := request(good, "cust-a", "site-a1"); err != nil {
			t.Fatalf("healthy customer failed: %v", err)
		}
	}
	if _, open := fake.Logins(); open != 1 {
		t.Fatalf("OpenAPI logins = %d; a failing customer must not force repeated re-logins", open)
	}
	if ok, failed := bad.RequestStats(); ok != 0 || failed != 5 {
		t.Fatalf("bad stats ok=%d failed=%d", ok, failed)
	}
	if ok, failed := good.RequestStats(); ok != 5 || failed != 0 {
		t.Fatalf("good stats ok=%d failed=%d", ok, failed)
	}
}

func TestMSPRootOpenAPIPathKeepsMSPSegment(t *testing.T) {
	client := &Client{mspMode: true}
	client.SetContextIDs("msp-1", "")
	req, _ := http.NewRequest("GET", "https://controller/openapi/v1/msp/stale/customers?page=1", nil)
	got, err := client.requestWithCurrentContext(req)
	if err != nil {
		t.Fatal(err)
	}
	if got.URL.Path != "/openapi/v1/msp/msp-1/customers" {
		t.Fatalf("path = %s", got.URL.Path)
	}

	// Non-MSP clients must never take the MSP path-segment branch.
	standard := &Client{}
	standard.SetContextIDs("real-cid", "site-1")
	nonMSPReq, _ := http.NewRequest("GET", "https://controller/openapi/v1/msp/sites/site-1/clients", nil)
	nonMSPGot, err := standard.requestWithCurrentContext(nonMSPReq)
	if err != nil {
		t.Fatal(err)
	}
	if nonMSPGot.URL.Path != "/openapi/v1/real-cid/sites/site-1/clients" {
		t.Fatalf("non-MSP path = %s", nonMSPGot.URL.Path)
	}
}

func TestFailingCustomerForbiddenNeverReauthenticatesEvenAfterCooldown(t *testing.T) {
	withMSPReauthInterval(t, 0)
	fake := mspfake.New(t)
	root, err := Configure(mspTestConfig(fake))
	if err != nil {
		t.Fatal(err)
	}
	fake.SetForbidden("cust-b", true)
	fake.ResetRequests()

	bad, _ := root.ForTarget("cust-b", "site-b1", "Default")
	good, _ := root.ForTarget("cust-a", "site-a1", "Default")

	for range 5 {
		req, _ := http.NewRequest("GET", fmt.Sprintf("%s/openapi/v1/cust-b/sites/site-b1/clients", fake.URL()), nil)
		resp, err := bad.MakeOpenApiRequest(req)
		if err != nil {
			t.Fatalf("expected HTTP 200 with -1005 body, got transport/auth error: %v", err)
		}
		body, readErr := ReadResponseBody(resp, "clients")
		_ = resp.Body.Close()
		if readErr != nil {
			t.Fatalf("ReadResponseBody: %v", readErr)
		}
		if vErr := ValidateAPIResponse(body, "clients"); vErr == nil || !strings.Contains(vErr.Error(), "-1005") {
			t.Fatalf("ValidateAPIResponse = %v, want errorCode -1005", vErr)
		}

		webReq, _ := http.NewRequest("GET", fmt.Sprintf("%s/cust-b/api/v2/settings/system/status", fake.URL()), nil)
		webResp, err := bad.MakeLoggedInRequest(webReq)
		if err != nil {
			t.Fatalf("expected HTTP 200 with -1005 web body, got error: %v", err)
		}
		webBody, readErr := ReadResponseBody(webResp, "status")
		_ = webResp.Body.Close()
		if readErr != nil {
			t.Fatalf("ReadResponseBody web: %v", readErr)
		}
		if vErr := ValidateAPIResponse(webBody, "status"); vErr == nil || !strings.Contains(vErr.Error(), "-1005") {
			t.Fatalf("ValidateAPIResponse web = %v, want errorCode -1005", vErr)
		}

		okReq, _ := http.NewRequest("GET", fmt.Sprintf("%s/openapi/v1/cust-a/sites/site-a1/clients", fake.URL()), nil)
		okResp, err := good.MakeOpenApiRequest(okReq)
		if err != nil {
			t.Fatalf("healthy customer failed: %v", err)
		}
		_ = okResp.Body.Close()
	}

	if web, open := fake.Logins(); web != 1 || open != 1 {
		t.Fatalf("logins web=%d open=%d, want 1/1 (-1005 must never trigger re-login)", web, open)
	}
	// Each cust-b call must send exactly one request (no wasted auth retry).
	if got := dataRequestsFor(fake.Requests(), "cust-b"); got != 10 {
		t.Fatalf("cust-b requests = %d, want 10 (5 OpenAPI + 5 Web, no retries)", got)
	}
	if ok, failed := bad.RequestStats(); ok != 0 || failed != 10 {
		t.Fatalf("bad stats ok=%d failed=%d, want 0/10", ok, failed)
	}
	if ok, failed := good.RequestStats(); ok != 5 || failed != 0 {
		t.Fatalf("good stats ok=%d failed=%d, want 5/0", ok, failed)
	}
}

func TestTargetViewRecoversFromImmediateTokenExpiryInsideCooldown(t *testing.T) {
	// Keep the full 30s cooldown active: definitive session/token expiry
	// (-1200 / -44112) must still recover immediately after startup.
	withMSPReauthInterval(t, 30*time.Second)
	fake := mspfake.New(t)
	root, err := Configure(mspTestConfig(fake))
	if err != nil {
		t.Fatal(err)
	}
	view, err := root.ForTarget("cust-a", "site-a1", "Default")
	if err != nil {
		t.Fatal(err)
	}

	fake.ExpireWebSessions()
	fake.ExpireAccessTokens()

	webReq, _ := http.NewRequest("GET", fmt.Sprintf("%s/cust-a/api/v2/settings/system/status", fake.URL()), nil)
	webResp, err := view.MakeLoggedInRequest(webReq)
	if err != nil {
		t.Fatalf("web request after immediate expiry failed: %v", err)
	}
	_ = webResp.Body.Close()

	openReq, _ := http.NewRequest("GET", fmt.Sprintf("%s/openapi/v1/cust-a/sites/site-a1/devices", fake.URL()), nil)
	openResp, err := view.MakeOpenApiRequest(openReq)
	if err != nil {
		t.Fatalf("OpenAPI request after immediate expiry failed: %v", err)
	}
	_ = openResp.Body.Close()

	if web, open := fake.Logins(); web != 2 || open != 2 {
		t.Fatalf("logins web=%d open=%d, want 2/2", web, open)
	}
}

func TestConcurrentTargetViewsCoalesceReauthenticationToSingleLogin(t *testing.T) {
	withMSPReauthInterval(t, 30*time.Second)
	fake := mspfake.New(t)
	root, err := Configure(mspTestConfig(fake))
	if err != nil {
		t.Fatal(err)
	}
	fake.ExpireWebSessions()
	fake.ExpireAccessTokens()

	const workers = 10
	start := make(chan struct{})
	errCh := make(chan error, workers*2)
	var wg sync.WaitGroup
	for range workers {
		view, err := root.ForTarget("cust-a", "site-a1", "Default")
		if err != nil {
			t.Fatal(err)
		}
		wg.Go(func() {
			<-start
			req, _ := http.NewRequest("GET", fmt.Sprintf("%s/openapi/v1/cust-a/sites/site-a1/devices", fake.URL()), nil)
			resp, err := view.MakeOpenApiRequest(req)
			if err != nil {
				errCh <- err
				return
			}
			_ = resp.Body.Close()
		})
		wg.Go(func() {
			<-start
			req, _ := http.NewRequest("GET", fmt.Sprintf("%s/cust-a/api/v2/settings/system/status", fake.URL()), nil)
			resp, err := view.MakeLoggedInRequest(req)
			if err != nil {
				errCh <- err
				return
			}
			_ = resp.Body.Close()
		})
	}
	close(start)
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent view request failed: %v", err)
	}
	if web, open := fake.Logins(); web != 2 || open != 2 {
		t.Fatalf("logins web=%d open=%d, want 2/2 (startup + 1 coalesced re-login each)", web, open)
	}
}

func TestAmbiguousHTTP403FromTargetViewRespectsReauthCooldown(t *testing.T) {
	withMSPReauthInterval(t, 30*time.Second)
	var tokenCalls atomic.Int32
	root := &Client{
		Config: &config.Config{
			Host:        "https://omada.example",
			ClientId:    "client-id",
			SecretId:    "client-secret",
			OpenAPIAuth: config.OpenAPIAuthClientCredentials,
		},
		ControllerKind:  config.SystemTypeMSP,
		OpenAPIAuthMode: config.OpenAPIAuthClientCredentials,
		mspMode:         true,
		requestCache:    map[string]cacheEntry{},
		httpClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch req.URL.Path {
			case "/api/info":
				return jsonResponse(`{"errorCode":0,"result":{"omadacId":"msp-1","mspMode":true}}`), nil
			case "/openapi/authorize/token":
				n := tokenCalls.Add(1)
				return jsonResponse(fmt.Sprintf(`{"errorCode":0,"result":{"accessToken":"tok-%d","refreshToken":"ref-%d","expiresIn":3600}}`, n, n)), nil
			case "/openapi/v1/cust-bad/sites/site-1/clients":
				return &http.Response{
					StatusCode: http.StatusForbidden,
					Status:     "403 Forbidden",
					Header:     make(http.Header),
					Body:       http.NoBody,
				}, nil
			case "/openapi/v1/cust-good/sites/site-1/clients":
				if req.Header.Get("Authorization") != "AccessToken=tok-1" {
					return &http.Response{StatusCode: http.StatusUnauthorized, Header: make(http.Header), Body: http.NoBody}, nil
				}
				return jsonResponse(`{"errorCode":0,"result":{"data":[]}}`), nil
			default:
				t.Fatalf("unexpected request %s", req.URL.Path)
				return nil, nil
			}
		})},
	}
	root.SetContextIDs("msp-1", "")
	if err := root.LoginOpenApi(); err != nil {
		t.Fatal(err)
	}

	bad, _ := root.ForTarget("cust-bad", "site-1", "Default")
	good, _ := root.ForTarget("cust-good", "site-1", "Default")

	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			req, _ := http.NewRequest("GET", "https://omada.example/openapi/v1/cust-bad/sites/site-1/clients", nil)
			resp, err := bad.MakeOpenApiRequest(req)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if err == nil {
				t.Error("expected 403 error from cust-bad")
			}
		})
	}
	wg.Wait()

	if calls := tokenCalls.Load(); calls != 1 {
		t.Fatalf("tokenCalls = %d, want 1 (403 inside cooldown must not rotate shared token)", calls)
	}
	req, _ := http.NewRequest("GET", "https://omada.example/openapi/v1/cust-good/sites/site-1/clients", nil)
	resp, err := good.MakeOpenApiRequest(req)
	if err != nil {
		t.Fatalf("healthy customer failed after cust-bad 403s: %v", err)
	}
	_ = resp.Body.Close()
}

func TestIsLoggedInCtxAndEnsureLoggedInCtxDelegateToRoot(t *testing.T) {
	fake := mspfake.New(t)
	root, err := Configure(mspTestConfig(fake))
	if err != nil {
		t.Fatal(err)
	}
	view, err := root.ForTarget("cust-a", "site-a1", "Default")
	if err != nil {
		t.Fatal(err)
	}
	fake.ResetRequests()

	loggedIn, err := view.isLoggedInCtx(t.Context())
	if err != nil || !loggedIn {
		t.Fatalf("isLoggedInCtx = (%v, %v), want (true, nil)", loggedIn, err)
	}
	fake.ExpireWebSessions()
	if err := view.ensureLoggedInCtx(t.Context()); err != nil {
		t.Fatalf("ensureLoggedInCtx: %v", err)
	}
	assertAuthUsesMSPID(t, fake.Requests(), "msp-1")
	if dataRequestsFor(fake.Requests(), "cust-a") != 0 {
		t.Fatal("ctx auth methods must delegate to MSP root, never customer path")
	}
}

func TestForTargetRequiresMSPMode(t *testing.T) {
	client := &Client{Config: &config.Config{}}
	if _, err := client.ForTarget("cust-a", "site-a1", "Default"); err == nil {
		t.Fatal("ForTarget must fail outside MSP mode")
	}
}

func TestMSPRefusesDeviceControl(t *testing.T) {
	fake := mspfake.New(t)
	root, err := Configure(mspTestConfig(fake))
	if err != nil {
		t.Fatal(err)
	}
	view, _ := root.ForTarget("cust-a", "site-a1", "Default")
	err = view.WithWebControlSession(context.Background(), "site-a1", func(*WebControlSession) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "MSP") {
		t.Fatalf("control error = %v", err)
	}
}
