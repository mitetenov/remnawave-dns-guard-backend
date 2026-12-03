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
	call := func(method, path string, payload any) row {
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
	cfg := bridgeConfig{"edge", "8.8.8.8", 8443, 443, "udp"}
	configure := func() { call("PUT", "/api/targets/bridge/bridge", cfg) }
	configure()
	bridgePoll := func(id string) []any {
		return call("POST", "/api/bridge/poll", row{"agent_id": id, "control_ok": true})["jobs"].([]any)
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
	other := call("POST", "/api/agent/poll", row{"agent_id": "other", "version": "1.10.0", "control_ok": true})["bridge_jobs"].([]any)
	if len(other) != 2 {
		t.Fatal("expected both checker legs")
	}
	for _, raw := range other {
		job := raw.(map[string]any)
		if job["leg"] == "direct_node" && !report("other", "direct_node", job["job_id"], "ok") {
			t.Fatal("second direct result rejected")
		}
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
