package guard

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Exercise the same authenticated endpoints used by both worker roles and the UI.
func TestBridgePathIsIndependentFromDNS(t *testing.T) {
	a, _ := panelTestApp(t)
	request := func(method, path string, payload any) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+a.config.AgentToken)
		r.AddCookie(&http.Cookie{Name: "dns_guard_session", Value: "test-session"})
		r.Header.Set("X-Requested-With", "DNSGuard")
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, r)
		return w
	}
	call := func(method, path string, payload any) row {
		t.Helper()
		w := request(method, path, payload)
		var result row
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil {
			t.Fatalf("%s returned %d %s", path, w.Code, w.Body)
		}
		return result
	}
	s := a.s
	p := defaultProfile()
	p.Protocol, p.Transport, p.Obfs, p.ObfsPassword = "hysteria2", "udp", "salamander", "fixture-secret"
	s.exec("INSERT INTO pools(id,interval_seconds,failure_threshold,recovery_threshold,automation_enabled,profile) VALUES('p',60,1,1,1,?)", s.encrypt(p))
	s.exec("INSERT INTO targets(id,pool_id,ip) VALUES('bridge','p','1.1.1.1')")
	cfg := bridgeConfig{"edge", "8.8.8.8", 8443, 443, "udp", ""}
	configure := func() { call("PUT", "/api/targets/bridge/bridge", cfg) }
	configure()
	bridgePoll := func(id string) []any {
		response := call("POST", "/api/bridge/poll", row{"agent_id": id, "control_ok": true})
		if response["bridge_batch_results"] != true {
			t.Fatal("bridge poll did not advertise batch reports")
		}
		return response["jobs"].([]any)
	}
	if len(bridgePoll("unassigned")) != 0 {
		t.Fatal("misassigned bridge job")
	}
	up := bridgePoll("edge")[0].(map[string]any)
	if len(bridgePoll("edge")) != 0 || up["ip"] != cfg.ServerIP || up["port"] != float64(8443) || up["obfs_password"] != "fixture-secret" {
		t.Fatal("wrong upstream job")
	}
	if s.one("SELECT id FROM agents") != nil {
		t.Fatal("bridge observer entered the DNS checker population")
	}
	poll := func(version string) row {
		return call("POST", "/api/agent/poll", row{"agent_id": "ru", "version": version, "control_ok": true})
	}
	if _, ok := poll("1.8.0")["bridge_jobs"]; ok {
		t.Fatal("legacy checker received bridge protocol")
	}
	legacy := poll("1.9.0")["bridge_jobs"].([]any)
	if len(legacy) != 1 || legacy[0].(map[string]any)["leg"] != nil {
		t.Fatal("1.9 checker received mixed jobs")
	}
	old := a.targetView(a.target("bridge"))["bridge"].(row)["direct_node"].([]row)[0]
	if old["reason"] != "agent_update_required" || truth(old["fresh"]) {
		t.Fatal("incorrect state for older checker", old)
	}
	in := legacy[0].(map[string]any)
	if in["ip"] != "1.1.1.1" || in["port"] != float64(443) || in["obfs_password"] != nil {
		t.Fatal("wrong ingress job")
	}
	report := func(id, leg string, job any, reason string) bool {
		return call("POST", "/api/bridge/result", row{"agent_id": id, "leg": leg, "job_id": job, "reason": reason})["accepted"].(bool)
	}
	if report("ru", "ingress", up["job_id"], "ok") || report("ru", "upstream", up["job_id"], "ok") {
		t.Fatal("wrong source accepted")
	}
	direct := poll("1.10.0")["bridge_jobs"].([]any)[0].(map[string]any)
	if direct["leg"] != "direct_node" || direct["ip"] != cfg.ServerIP || direct["port"] != float64(cfg.ServerPort) ||
		direct["transport"] != "udp" || direct["obfs_password"] != p.ObfsPassword {
		t.Fatal("wrong direct endpoint")
	}
	if report("edge", "direct_node", direct["job_id"], "ok") || report("ru", "ingress", direct["job_id"], "ok") ||
		!report("ru", "direct_node", direct["job_id"], "connection_refused") || report("ru", "direct_node", direct["job_id"], "ok") {
		t.Fatal("direct lease was not bound to its source and leg")
	}
	configure() // An idempotent save must preserve observations and leases.
	if !report("ru", "ingress", in["job_id"], "ok") || !report("edge", "upstream", up["job_id"], "timeout") || report("edge", "upstream", up["job_id"], "ok") {
		t.Fatal("incorrect lease consumption")
	}
	view := a.targetView(a.target("bridge"))
	bridge := view["bridge"].(row)
	bypass := bridge["direct_node"].([]row)[0]
	if bypass["reason"] != "connection_refused" || bypass["outcome"] != "failure" || !truth(bypass["fresh"]) {
		t.Fatalf("incorrect direct observation: %+v", bypass)
	}
	entry := bridge["ingress"].([]row)[0]
	exit := bridge["upstream"].(row)
	if entry["outcome"] != "success" || !truth(entry["fresh"]) || exit["outcome"] != "failure" || !truth(exit["fresh"]) || truth(view["probe_fresh"]) {
		t.Fatalf("incorrect independence: %+v", view)
	}
	if truth(view["failures"]) || truth(view["successes"]) || view["dns_pending_action"] != nil || !truth(view["dns_present"]) || s.one("SELECT * FROM target_checks WHERE outcome IS NOT NULL") != nil {
		t.Fatal("segment failure changed DNS evidence")
	}
	checker := call("POST", "/api/agent/poll", row{"agent_id": "other", "version": "1.11.0", "control_ok": true})
	other := checker["bridge_jobs"].([]any)
	if len(other) != 2 || checker["bridge_batch_results"] != true {
		t.Fatal("expected both checker legs and batch reporting")
	}
	var observations []row
	for _, raw := range other {
		job := raw.(map[string]any)
		leg, reason := "ingress", "control_unhealthy"
		if job["leg"] == "direct_node" {
			leg, reason = "direct_node", "ok"
		}
		observations = append(observations, row{"job_id": job["job_id"], "leg": leg, "reason": reason})
	}
	const batchPath = "/api/bridge/results"
	for _, malformed := range []any{
		nil, []row{}, []row{observations[0], observations[0], observations[0], observations[0], observations[0]},
		[]row{observations[0], {"job_id": "bad", "leg": "ingress", "reason": "bogus"}},
		[]row{observations[0], {"job_id": nil, "leg": "upstream", "reason": "ok"}},
		[]row{observations[0], {"job_id": "bad", "leg": "upstream", "reason": "ok", "extra": "field"}},
	} {
		if w := request("POST", batchPath, row{"agent_id": "other", "results": malformed}); w.Code != 422 {
			t.Fatalf("malformed batch returned %d", w.Code)
		}
	}
	batch := func(agentID string, observations []row) float64 {
		return call("POST", batchPath, row{"agent_id": agentID, "results": observations})["accepted"].(float64)
	}
	if batch("ru", observations) != 0 {
		t.Fatal("foreign batch consumed leases")
	}
	mixed := append([]row{{"job_id": "stale", "leg": "direct_node", "reason": "ok"}, observations[0]}, observations...)
	if batch("other", mixed) != 2 || batch("other", mixed) != 0 {
		t.Fatal("expected two fresh leases and an idempotent replay")
	}
	if got := s.one("SELECT outcome FROM bridge_probes WHERE agent_id='other' AND leg='ingress'"); got["outcome"] != "unknown" {
		t.Fatal("batch lost the post-probe control verdict", got)
	}
	directViews := a.targetView(a.target("bridge"))["bridge"].(row)["direct_node"].([]row)
	if len(directViews) != 2 {
		t.Fatal("missing checker observations")
	}
	for _, item := range directViews {
		if (item["agent_id"] == "other") != (item["outcome"] == "success") {
			t.Fatal("checker results mixed", item)
		}
	}
	s.exec("UPDATE agents SET healthy=0 WHERE id='ru'")
	if s.one("SELECT 1 FROM bridge_probes WHERE agent_id='ru' AND leg='direct_node'") != nil {
		t.Fatal("invalidated checker retained direct measurement")
	}
	s.exec("UPDATE bridge_observers SET last_seen=0")
	if truth(a.targetView(a.target("bridge"))["bridge"].(row)["upstream"].(row)["fresh"]) {
		t.Fatal("offline observer is fresh")
	}
	s.exec("UPDATE bridge_probes SET next_due=0")
	second := bridgePoll("edge")[0].(map[string]any)
	cfg.ServerIP = "8.8.4.4"
	configure()
	if report("edge", "upstream", second["job_id"], "ok") {
		t.Fatal("old destination result accepted after editing")
	}
	replaced := bridgePoll("edge")[0].(map[string]any)
	if replaced["ip"] != "8.8.4.4" {
		t.Fatal("old destination scheduled")
	}
	s.exec("UPDATE pools SET revision=revision+1 WHERE id='p'")
	if report("edge", "upstream", replaced["job_id"], "ok") {
		t.Fatal("old profile result accepted")
	}
	disabled := bridgePoll("edge")[0].(map[string]any)
	s.exec("UPDATE targets SET manual_enabled=0")
	if report("edge", "upstream", disabled["job_id"], "ok") || len(bridgePoll("edge")) != 0 {
		t.Fatal("disabled target accepted/scheduled diagnostics")
	}
	call("DELETE", "/api/targets/bridge/bridge", nil)
	if a.targetView(a.target("bridge"))["bridge"] != nil {
		t.Fatal("configuration survived removal")
	}
}

// The bridge form offers polled and assigned bridge agents with the address of their machine.
func TestBridgeAgentsListPollingAddress(t *testing.T) {
	a, _ := panelTestApp(t)
	call := func(method, path, realIP string, payload any) any {
		t.Helper()
		body, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+a.config.AgentToken)
		r.AddCookie(&http.Cookie{Name: "dns_guard_session", Value: "test-session"})
		r.Header.Set("X-Requested-With", "DNSGuard")
		if realIP != "" {
			r.Header.Set("X-Real-IP", realIP)
		}
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, r)
		var result any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil {
			t.Fatalf("%s returned %d %s", path, w.Code, w.Body)
		}
		return result
	}
	s := a.s
	s.exec("INSERT INTO pools(id,interval_seconds,failure_threshold,recovery_threshold,automation_enabled) VALUES('p',60,1,1,1)")
	s.exec("INSERT INTO targets(id,pool_id,ip) VALUES('t','p','1.1.1.1')")
	call("PUT", "/api/targets/t/bridge", "", bridgeConfig{"assigned", "8.8.8.8", 443, 443, "tcp", ""})
	call("POST", "/api/bridge/poll", "203.0.113.7", row{"agent_id": "edge", "control_ok": true})
	call("POST", "/api/bridge/poll", "::ffff:198.51.100.4", row{"agent_id": "198.51.100.9", "control_ok": false})
	s.exec("INSERT INTO managed_servers(id,host,port,username,host_key,created_at) VALUES('m','198.51.100.9',22,'root','k','2026-01-01')")
	agents := call("GET", "/api/bridge/agents", "", nil).([]any)
	want := []struct {
		id, address     any
		online, healthy bool
	}{{"198.51.100.9", "198.51.100.9", true, false}, {"assigned", nil, false, false}, {"edge", "203.0.113.7", true, true}}
	if len(agents) != len(want) {
		t.Fatalf("unexpected bridge agents %v", agents)
	}
	for i, w := range want {
		got := agents[i].(map[string]any)
		if got["id"] != w.id || got["address"] != w.address || got["online"] != w.online || got["healthy"] != w.healthy {
			t.Fatalf("bridge agent %d = %v", i, got)
		}
	}
	call("POST", "/api/bridge/poll", "203.0.113.8", row{"agent_id": "edge", "control_ok": true})
	if got := call("GET", "/api/bridge/agents", "", nil).([]any)[2].(map[string]any)["address"]; got != "203.0.113.8" {
		t.Fatalf("polling address was not refreshed: %v", got)
	}
}

// Checkers probe the ingress of the bridge the user picked, not the target's IP: a pool
// address may be the node itself while clients reach the bridge under another name.
func TestBridgeIngressProbesTheBridgeAddress(t *testing.T) {
	a, _ := panelTestApp(t)
	request := func(method, path, realIP string, payload any) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+a.config.AgentToken)
		r.AddCookie(&http.Cookie{Name: "dns_guard_session", Value: "test-session"})
		r.Header.Set("X-Requested-With", "DNSGuard")
		if realIP != "" {
			r.Header.Set("X-Real-IP", realIP)
		}
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, r)
		return w
	}
	call := func(method, path string, payload any) row {
		t.Helper()
		w := request(method, path, "", payload)
		var result row
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil {
			t.Fatalf("%s returned %d %s", path, w.Code, w.Body)
		}
		return result
	}
	s := a.s
	s.exec("INSERT INTO pools(id,interval_seconds,failure_threshold,recovery_threshold,automation_enabled) VALUES('p',60,1,1,1)")
	s.exec("INSERT INTO targets(id,pool_id,ip) VALUES('node','p','94.249.179.199')")
	ingress := func() map[string]any {
		t.Helper()
		s.exec("UPDATE bridge_probes SET next_due=0")
		jobs := call("POST", "/api/agent/poll", row{"agent_id": "ru", "version": "1.11.0", "control_ok": true})["bridge_jobs"].([]any)
		for _, raw := range jobs {
			if job := raw.(map[string]any); job["leg"] == nil {
				return job
			}
		}
		t.Fatalf("no ingress job in %v", jobs)
		return nil
	}
	view := func() row { return a.targetView(a.target("node"))["bridge"].(row) }

	cfg := bridgeConfig{"spaten", "94.249.179.199", 443, 443, "udp", "5.175.179.128"}
	call("PUT", "/api/targets/node/bridge", cfg)
	first := ingress()
	if first["ip"] != "5.175.179.128" || first["port"] != float64(443) {
		t.Fatalf("ingress probed %v instead of the bridge", first)
	}
	if got := view()["bridge_ip"]; got != "5.175.179.128" {
		t.Fatalf("view shows bridge %v", got)
	}
	cfg.BridgeIP = "5.175.179.129"
	call("PUT", "/api/targets/node/bridge", cfg)
	if call("POST", "/api/bridge/result", row{"agent_id": "ru", "leg": "ingress", "job_id": first["job_id"], "reason": "ok"})["accepted"].(bool) {
		t.Fatal("result for the previous bridge address accepted")
	}
	if got := ingress()["ip"]; got != "5.175.179.129" {
		t.Fatalf("edited bridge address not probed: %v", got)
	}
	for _, bad := range []string{"10.0.0.1", "2001:db8::1", "bridge.example.com"} {
		cfg.BridgeIP = bad
		if w := request("PUT", "/api/targets/node/bridge", "", cfg); w.Code != 422 {
			t.Fatalf("bridge_ip %q returned %d", bad, w.Code)
		}
	}

	// Clients that do not send bridge_ip get the public address of the bridge agent.
	request("POST", "/api/bridge/poll", "172.18.0.4", row{"agent_id": "proxied", "control_ok": true})
	request("POST", "/api/bridge/poll", "45.128.60.167", row{"agent_id": "br00-finland", "control_ok": true})
	for agent, want := range map[string]string{"proxied": "94.249.179.199", "br00-finland": "45.128.60.167", "unknown": "94.249.179.199"} {
		call("PUT", "/api/targets/node/bridge", bridgeConfig{agent, "94.249.179.199", 443, 443, "udp", ""})
		if got := view()["bridge_ip"]; got != want {
			t.Fatalf("default bridge address for %s = %v, want %s", agent, got, want)
		}
	}
	s.exec("INSERT INTO managed_servers(id,host,port,username,host_key,created_at) VALUES('m','5.175.179.128',22,'root','k','2026-01-01')")
	call("PUT", "/api/targets/node/bridge", bridgeConfig{"5.175.179.128", "94.249.179.199", 443, 443, "udp", ""})
	if got := view()["bridge_ip"]; got != "5.175.179.128" {
		t.Fatalf("managed server address not used: %v", got)
	}

	// Diagnostics saved before bridge_ip existed move to the bridge and drop stale ingress results.
	ingress()
	s.exec("UPDATE bridge_configs SET bridge_ip=NULL")
	s.exec("UPDATE bridge_probes SET checked=1,outcome='failure',reason='timeout'")
	if got := view()["bridge_ip"]; got != "94.249.179.199" {
		t.Fatalf("legacy view does not show the probed address: %v", got)
	}
	s.backfillBridgeAddresses()
	if got := view()["bridge_ip"]; got != "5.175.179.128" {
		t.Fatalf("legacy diagnostic not moved to the bridge: %v", got)
	}
	if s.one("SELECT 1 FROM bridge_probes WHERE leg='ingress'") != nil {
		t.Fatal("ingress result for the old address survived the backfill")
	}
	if got := ingress()["ip"]; got != "5.175.179.128" {
		t.Fatalf("backfilled bridge not probed: %v", got)
	}
}
