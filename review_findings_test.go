package guard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

func checkEventCount(t *testing.T, a *App) int {
	t.Helper()
	return int(num(a.s.one("SELECT COUNT(*) n FROM events WHERE type='check'")["n"]))
}

func TestProbeEventsAreRecordedOnlyWhenTheObservationChanges(t *testing.T) {
	a, _ := panelTestApp(t)
	s, now := a.s, nowSeconds()
	s.exec("INSERT INTO pools (id,interval_seconds,failure_threshold,recovery_threshold,automation_enabled) VALUES ('p',60,3,3,0)")
	s.exec("INSERT INTO targets (id,pool_id,ip) VALUES ('t','p','198.18.0.1')")
	s.exec("INSERT INTO agents (id,last_seen,healthy,version) VALUES ('a',?,1,'1.11.0')", now)
	failed := "connection_failed"
	timeout := "probe_timeout"
	steps := []struct {
		result Result
		events int
	}{
		{Result{OK: true}, 1},
		{Result{OK: true}, 1},
		{Result{Error: &failed}, 2},
		{Result{Error: &failed}, 2},
		{Result{Error: &timeout}, 3},
		{Result{OK: true}, 4},
	}
	for i, step := range steps {
		now += 1
		s.exec("UPDATE agents SET last_seen=? WHERE id='a'", now)
		a.recordProbe(a.target("t"), a.pool("p"), s.one("SELECT * FROM agents WHERE id='a'"), step.result, now)
		if got := checkEventCount(t, a); got != step.events {
			t.Fatalf("step %d: %d check events, want %d", i, got, step.events)
		}
	}
	if got := num(s.one("SELECT successes FROM target_checks WHERE target_id='t'")["successes"]); got != 1 {
		t.Fatalf("streak was not recorded for unlogged observations: %v", got)
	}
}

func TestEventRetentionRunsPeriodically(t *testing.T) {
	a, _ := panelTestApp(t)
	old := iso(time.Now().Add(-eventRetention - time.Hour))
	a.s.exec("INSERT INTO events VALUES ('old',?,'info','system','old',NULL,NULL)", old)
	a.s.event("info", "system", "fresh", nil, nil)
	if a.s.one("SELECT id FROM events WHERE id='old'") == nil {
		t.Fatal("inserting an event must not run retention")
	}
	a.RunOnce()
	if a.s.one("SELECT id FROM events WHERE id='old'") != nil {
		t.Fatal("periodic retention kept an expired event")
	}
	if a.s.one("SELECT id FROM events WHERE message='fresh'") == nil {
		t.Fatal("periodic retention removed a fresh event")
	}
}

func TestLoginThrottleIsPerClient(t *testing.T) {
	a, _ := panelTestApp(t)
	login := func(ip, password string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"admin","password":"`+password+`"}`))
		req.Header.Set("Origin", "http://testserver")
		req.Header.Set("X-Real-IP", ip)
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, req)
		return w
	}
	for range loginAttempts {
		if w := login("198.51.100.1", "wrong"); w.Code != 401 {
			t.Fatalf("wrong password response: %d", w.Code)
		}
	}
	if w := login("198.51.100.1", "password"); w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("throttled client response: %d", w.Code)
	}
	if w := login("198.51.100.2", "password"); w.Code != 200 {
		t.Fatalf("another client was locked out: %d %s", w.Code, w.Body)
	}
}

func TestLogoutClearsCookieWithoutLiveSession(t *testing.T) {
	a, _ := panelTestApp(t)
	req := httptest.NewRequest("POST", "/api/auth/logout", nil)
	req.Header.Set("Origin", "http://testserver")
	req.AddCookie(&http.Cookie{Name: "dns_guard_session", Value: "expired"})
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, req)
	if w.Code != 200 || !strings.Contains(w.Header().Get("Set-Cookie"), "Max-Age=0") {
		t.Fatalf("logout response: %d %q", w.Code, w.Header().Get("Set-Cookie"))
	}
	req = httptest.NewRequest("POST", "/api/auth/logout", nil)
	req.Header.Set("Origin", "https://attacker.example")
	w = httptest.NewRecorder()
	a.Handler().ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatalf("cross-origin logout response: %d", w.Code)
	}
}

func TestEventSearchAndTimeRange(t *testing.T) {
	app, request := panelTestApp(t)
	for _, event := range []struct{ id, stamp, message string }{
		{"early", "2026-11-20T10:00:00.000000Z", "Agent ru-1: Probe failed: probe_timeout"},
		{"middle", "2026-11-21T10:00:00.000000Z", "Agent ru-1: Probe succeeded"},
		{"literal", "2026-11-21T11:00:00.000000Z", "100% done_ok"},
		{"late", "2026-11-22T10:00:00.000000Z", "Agent ru-2: Probe failed: probe_timeout"},
		{"decoy", "2026-11-19T10:00:00.000000Z", "100X doneXok"},
	} {
		app.s.exec("INSERT INTO events VALUES (?,?,'info','check',?,NULL,NULL)", event.id, event.stamp, event.message)
	}
	ids := func(query string) []string {
		t.Helper()
		w := request("GET", "/api/events?"+query)
		var events []row
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &events) != nil {
			t.Fatalf("events response for %q: %d %s", query, w.Code, w.Body)
		}
		out := []string{}
		for _, event := range events {
			out = append(out, str(event["id"]))
		}
		return out
	}
	if got := ids("q=" + url.QueryEscape("PROBE FAILED")); !slices.Equal(got, []string{"late", "early"}) {
		t.Fatalf("case-insensitive search: %v", got)
	}
	if got := ids("q=" + url.QueryEscape("0%")); !slices.Equal(got, []string{"literal"}) {
		t.Fatalf("wildcards must be literal: %v", got)
	}
	if got := ids("q=done_ok"); !slices.Equal(got, []string{"literal"}) {
		t.Fatalf("underscore must be literal: %v", got)
	}
	if got := ids("since=2026-11-21T00:00:00Z&until=" + url.QueryEscape("2026-11-22T00:00:00+00:00")); !slices.Equal(got, []string{"literal", "middle"}) {
		t.Fatalf("time range: %v", got)
	}
	if w := request("GET", "/api/events?since=yesterday"); w.Code != 422 {
		t.Fatalf("invalid since response: %d", w.Code)
	}
}

func TestIntegrationCanBeDisconnected(t *testing.T) {
	a, request := panelTestApp(t)
	a.s.set("remnawave_url", "https://panel.example.com")
	a.s.set("remnawave_api_token", "token")
	w := request("DELETE", "/api/integrations/cloudflare")
	var settings row
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &settings) != nil || settings["cloudflare_configured"] != false || settings["remnawave_configured"] != true {
		t.Fatalf("cloudflare disconnect: %d %s", w.Code, w.Body)
	}
	w = request("DELETE", "/api/integrations/remnawave")
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &settings) != nil || settings["remnawave_configured"] != false || settings["remnawave_url"] != "" {
		t.Fatalf("remnawave disconnect: %d %s", w.Code, w.Body)
	}
	if w := request("DELETE", "/api/integrations/unknown"); w.Code != 404 {
		t.Fatalf("unknown integration response: %d", w.Code)
	}
}

func TestCloudflareStatusErrorsNameTheFailureClass(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   any
		want   string
	}{
		{403, row{"success": false, "errors": []any{row{"code": 10000, "message": "secret detail"}}}, "API token (HTTP 403, code 10000)"},
		{401, "not json", "API token (HTTP 401)"},
		{400, row{"success": false, "errors": []any{row{"code": 6003, "message": "Invalid request headers"}}}, "API token (HTTP 400, code 6003)"},
		{429, row{}, "rate limit"},
		{503, row{}, "temporarily unavailable (HTTP 503)"},
		{400, row{"errors": []any{row{"code": 81057}}}, "rejected the request (HTTP 400, code 81057)"},
	} {
		c := &Cloudflare{"secret", providerClient(&http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return response(tc.body, tc.status), nil })})}
		_, err := c.zones()
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "secret") {
			t.Fatalf("HTTP %d error: %v", tc.status, err)
		}
	}
}

func TestDescribeFailureOmitsRequestURL(t *testing.T) {
	err := &url.Error{Op: "Post", URL: "https://api.telegram.org/botSECRET/sendMessage", Err: http.ErrHandlerTimeout}
	if got := describeFailure(err); strings.Contains(got, "SECRET") || !strings.Contains(got, "Post") {
		t.Fatalf("unsafe failure description: %q", got)
	}
}

func TestFileStoreKeepsConnectionPragmasAndReads(t *testing.T) {
	path := t.TempDir() + "/guard.db"
	a, err := New(testConfig(path), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	for _, pragma := range []struct{ name, want string }{{"foreign_keys", "1"}, {"busy_timeout", "10000"}, {"synchronous", "1"}} {
		var value string
		if err := a.s.db.QueryRow("PRAGMA " + pragma.name).Scan(&value); err != nil || value != pragma.want {
			t.Fatalf("PRAGMA %s = %q (%v), want %s", pragma.name, value, err, pragma.want)
		}
	}
	a.s.exec("INSERT INTO sessions VALUES (?,?,?)", digest("file-session"), "admin", nowSeconds()+60)
	if rows := a.s.read("SELECT username FROM sessions WHERE token=?", digest("file-session")); len(rows) != 1 {
		t.Fatalf("reader did not see committed session: %v", rows)
	}
	if _, err := a.s.reader.Exec("DELETE FROM sessions"); err == nil {
		t.Fatal("reader connection accepted a write")
	}
}
