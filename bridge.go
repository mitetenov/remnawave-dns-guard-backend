package guard

import (
	"net/http"
	"net/netip"
	"sort"
)

const maxBridgeJobs = 4

type bridgeConfig struct {
	AgentID     string `json:"agent_id"`
	ServerIP    string `json:"server_ip"`
	ServerPort  int    `json:"server_port"`
	IngressPort int    `json:"ingress_port"`
	Transport   string `json:"transport"`
	// BridgeIP is the public address of the bridge in front of the node: checkers probe
	// its ingress port there. It is not the target's IP, which may be the node itself.
	BridgeIP string `json:"bridge_ip,omitempty"`
}

func (s *Store) initializeBridges() {
	s.exec(`CREATE TABLE IF NOT EXISTS bridge_configs (
 target_id TEXT PRIMARY KEY REFERENCES targets(id) ON DELETE CASCADE,
 agent_id TEXT NOT NULL, server_ip TEXT NOT NULL, server_port INTEGER NOT NULL,
 ingress_port INTEGER NOT NULL, transport TEXT NOT NULL);
 CREATE INDEX IF NOT EXISTS bridge_assignment ON bridge_configs(agent_id);
 CREATE TABLE IF NOT EXISTS bridge_observers (id TEXT PRIMARY KEY, last_seen REAL NOT NULL, healthy INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS bridge_probes (
 target_id TEXT NOT NULL REFERENCES bridge_configs(target_id) ON DELETE CASCADE,
 leg TEXT NOT NULL, agent_id TEXT NOT NULL, next_due REAL NOT NULL DEFAULT 0,
 job_id TEXT UNIQUE, lease_until REAL, checked REAL, outcome TEXT, reason TEXT,
 PRIMARY KEY(target_id,leg,agent_id));
 CREATE INDEX IF NOT EXISTS bridge_schedule ON bridge_probes(leg,agent_id,next_due);
 CREATE TRIGGER IF NOT EXISTS invalidate_bridge_target AFTER UPDATE OF ip,manual_enabled,dns_action ON targets
 WHEN NEW.ip IS NOT OLD.ip OR NEW.manual_enabled IS NOT OLD.manual_enabled OR
 (NEW.dns_action='replace_ip' AND NEW.dns_action IS NOT OLD.dns_action)
 BEGIN DELETE FROM bridge_probes WHERE target_id=NEW.id; END;
 CREATE TRIGGER IF NOT EXISTS invalidate_bridge_profile AFTER UPDATE OF revision ON pools WHEN NEW.revision IS NOT OLD.revision
 BEGIN DELETE FROM bridge_probes WHERE target_id IN (SELECT id FROM targets WHERE pool_id=NEW.id); END;
 CREATE TRIGGER IF NOT EXISTS invalidate_bridge_ingress AFTER UPDATE OF last_seen,healthy,direct_enabled ON agents
 WHEN NEW.last_seen-OLD.last_seen>90 OR NEW.healthy IS NOT OLD.healthy OR NEW.direct_enabled IS NOT OLD.direct_enabled
 BEGIN DELETE FROM bridge_probes WHERE leg='ingress' AND agent_id=NEW.id; END;
 CREATE TRIGGER IF NOT EXISTS invalidate_direct_node AFTER UPDATE OF last_seen,healthy,direct_enabled,version ON agents
 WHEN NEW.last_seen-OLD.last_seen>90 OR NEW.healthy IS NOT OLD.healthy OR
 NEW.direct_enabled IS NOT OLD.direct_enabled OR NEW.version IS NOT OLD.version
 BEGIN DELETE FROM bridge_probes WHERE leg='direct_node' AND agent_id=NEW.id; END;`)
	existing := map[string]bool{}
	for _, column := range s.all("PRAGMA table_info(bridge_observers)") {
		existing[str(column["name"])] = true
	}
	if !existing["address"] {
		s.exec("ALTER TABLE bridge_observers ADD COLUMN address TEXT")
	}
	existing = map[string]bool{}
	for _, column := range s.all("PRAGMA table_info(bridge_configs)") {
		existing[str(column["name"])] = true
	}
	if !existing["bridge_ip"] {
		s.exec("ALTER TABLE bridge_configs ADD COLUMN bridge_ip TEXT")
	}
}

// backfillBridgeAddresses gives diagnostics saved before bridge_ip existed the address of
// their bridge agent. Those probed the target's IP, which is wrong when the target is the
// node behind the bridge. It runs after managed servers exist, since they name the address.
func (s *Store) backfillBridgeAddresses() {
	s.transaction(func() {
		for _, cfg := range s.all("SELECT b.target_id,b.agent_id,t.ip FROM bridge_configs b JOIN targets t ON t.id=b.target_id WHERE b.bridge_ip IS NULL") {
			ip := s.defaultBridgeIP(str(cfg["agent_id"]), str(cfg["ip"]))
			s.exec("UPDATE bridge_configs SET bridge_ip=? WHERE target_id=?", ip, cfg["target_id"])
			if ip != str(cfg["ip"]) {
				s.exec("DELETE FROM bridge_probes WHERE target_id=? AND leg='ingress'", cfg["target_id"])
			}
		}
	})
}

// defaultBridgeIP is the bridge address used when the UI does not send one: the public
// IPv4 of the machine the bridge agent runs on, otherwise the target's IP as before.
func (s *Store) defaultBridgeIP(agentID, targetIP string) string {
	for _, server := range s.all("SELECT host FROM managed_servers ORDER BY created_at,id") {
		if host := str(server["host"]); managedServerAgentID(host) == agentID && publicIPv4(host) {
			return host
		}
	}
	if observer := s.one("SELECT address FROM bridge_observers WHERE id=?", agentID); observer != nil && publicIPv4(str(observer["address"])) {
		return str(observer["address"])
	}
	return targetIP
}

// bridgeAgentAddress is the address a bridge agent polls from. The bundled nginx replaces
// X-Real-IP with the connecting address, so it names the machine the agent runs on.
func bridgeAgentAddress(r *http.Request) any {
	ip, err := netip.ParseAddr(loginClient(r))
	if err != nil || ip.Zone() != "" {
		return nil
	}
	return ip.Unmap().String()
}

// bridgeAgentViews lists the bridge agents the UI can assign to a target: those that have
// polled and those already assigned. A managed server whose agent ID matches gives its
// configured address, which beats the polling address behind a proxy or NAT.
func (s *Store) bridgeAgentViews() []row {
	now := nowSeconds()
	managed := map[string]string{}
	for _, server := range s.all("SELECT host FROM managed_servers ORDER BY created_at,id") {
		host := str(server["host"])
		if id := managedServerAgentID(host); managed[id] == "" {
			managed[id] = host
		}
	}
	address := func(id string, observed any) any {
		if host := managed[id]; host != "" {
			return host
		}
		return observed
	}
	views := map[string]row{}
	for _, observer := range s.all("SELECT id,last_seen,healthy,address FROM bridge_observers") {
		id := str(observer["id"])
		online := now-num(observer["last_seen"]) <= controlFreshSeconds
		views[id] = row{"id": id, "address": address(id, observer["address"]), "online": online,
			"healthy": online && truth(observer["healthy"]), "last_seen": iso(fromSeconds(num(observer["last_seen"])))}
	}
	for _, cfg := range s.all("SELECT DISTINCT agent_id FROM bridge_configs") {
		if id := str(cfg["agent_id"]); views[id] == nil {
			views[id] = row{"id": id, "address": address(id, nil), "online": false, "healthy": false, "last_seen": nil}
		}
	}
	out := make([]row, 0, len(views))
	for _, view := range views {
		out = append(out, view)
	}
	sort.Slice(out, func(i, j int) bool { return str(out[i]["id"]) < str(out[j]["id"]) })
	return out
}

// Diagnostics have their own leases and observations. Neither participant in
// this protocol can submit a segment result as evidence for a DNS decision.
func (s *Store) bridgeJobs(primaryLeg, agentID string, now float64, includeDirectNode bool) []row {
	jobs := []row{}
	legs := []string{primaryLeg}
	if includeDirectNode {
		legs = append(legs, "direct_node")
	}
	for _, leg := range legs {
		s.exec(`INSERT OR IGNORE INTO bridge_probes(target_id,leg,agent_id)
 SELECT targets.id,?,? FROM bridge_configs b JOIN targets ON targets.id=b.target_id
 WHERE `+probeEligibleTarget+` AND (?!='upstream' OR b.agent_id=?)`, leg, agentID, leg, agentID)
	}
	capacity := maxBridgeJobs - int(num(s.one(`SELECT count(*) n FROM bridge_probes
 WHERE (leg=? OR (? AND leg='direct_node')) AND agent_id=? AND lease_until>?`, primaryLeg, includeDirectNode, agentID, now)["n"]))
	if capacity <= 0 {
		return jobs
	}
	for _, task := range s.all(`SELECT d.target_id,d.leg,COALESCE(b.bridge_ip,t.ip) bridge_ip,b.server_ip,b.ingress_port,b.server_port,b.transport,p.interval_seconds,p.profile
 FROM bridge_probes d JOIN bridge_configs b ON b.target_id=d.target_id
 JOIN targets t ON t.id=d.target_id JOIN pools p ON p.id=t.pool_id
 WHERE (d.leg=? OR (? AND d.leg='direct_node')) AND d.agent_id=? AND d.next_due<=? AND (d.job_id IS NULL OR d.lease_until<=?)
 AND t.manual_enabled=1 AND (t.dns_action IS NULL OR t.dns_action!='replace_ip')
 ORDER BY d.next_due,d.target_id,d.leg LIMIT ?`, primaryLeg, includeDirectNode, agentID, now, now, capacity) {
		id := uid()
		leg := str(task["leg"])
		ip, port := task["bridge_ip"], task["ingress_port"]
		if leg != "ingress" {
			ip, port = task["server_ip"], task["server_port"]
		}
		s.exec("UPDATE bridge_probes SET job_id=?,lease_until=?,next_due=? WHERE target_id=? AND leg=? AND agent_id=?", id, now+60, now+max(10, num(task["interval_seconds"])), task["target_id"], leg, agentID)
		job := row{"job_id": id, "ip": ip, "port": port, "transport": task["transport"]}
		if leg == "direct_node" {
			job["leg"] = leg
		}
		if leg != "ingress" && task["transport"] == "udp" && task["profile"] != nil {
			profile := s.profile(task)
			if profile.Protocol == "hysteria2" && profile.Obfs == "salamander" {
				job["obfs_password"] = profile.ObfsPassword
			}
		}
		jobs = append(jobs, job)
	}
	return jobs
}

func (a *App) bridgeRoutes() {
	a.route("GET /api/bridge/agents", "ui", func(w http.ResponseWriter, r *http.Request) any {
		return a.withStore(func() any { return a.s.bridgeAgentViews() })
	})
	a.route("PUT /api/targets/{id}/bridge", "ui", func(w http.ResponseWriter, r *http.Request) any {
		var cfg bridgeConfig
		bodyObject(w, r, &cfg, []string{"agent_id", "server_ip", "server_port", "ingress_port", "transport"})
		if !agentPattern.MatchString(cfg.AgentID) || !textLength(cfg.AgentID, 1, 100) || !publicIPv4(cfg.ServerIP) ||
			cfg.BridgeIP != "" && !publicIPv4(cfg.BridgeIP) ||
			cfg.ServerPort < 1 || cfg.ServerPort > 65535 || cfg.IngressPort < 1 || cfg.IngressPort > 65535 || !oneOf(cfg.Transport, "tcp", "udp") {
			invalid("bridge")
		}
		return a.withStore(func() any {
			id := r.PathValue("id")
			target := a.target(id)
			a.s.transaction(func() {
				if cfg.BridgeIP == "" {
					cfg.BridgeIP = a.s.defaultBridgeIP(cfg.AgentID, str(target["ip"]))
				}
				if a.s.one("SELECT 1 FROM bridge_configs WHERE target_id=? AND agent_id=? AND server_ip=? AND server_port=? AND ingress_port=? AND transport=? AND bridge_ip=?", id, cfg.AgentID, cfg.ServerIP, cfg.ServerPort, cfg.IngressPort, cfg.Transport, cfg.BridgeIP) != nil {
					return
				}
				a.s.exec("DELETE FROM bridge_configs WHERE target_id=?", id)
				a.s.exec("INSERT INTO bridge_configs(target_id,agent_id,server_ip,server_port,ingress_port,transport,bridge_ip) VALUES (?,?,?,?,?,?,?)", id, cfg.AgentID, cfg.ServerIP, cfg.ServerPort, cfg.IngressPort, cfg.Transport, cfg.BridgeIP)
			})
			return row{"ok": true}
		})
	})
	a.route("DELETE /api/targets/{id}/bridge", "ui", func(w http.ResponseWriter, r *http.Request) any {
		return a.withStore(func() any {
			id := r.PathValue("id")
			a.target(id)
			a.s.exec("DELETE FROM bridge_configs WHERE target_id=?", id)
			return row{"ok": true}
		})
	})
	a.route("POST /api/bridge/poll", "agent", func(w http.ResponseWriter, r *http.Request) any {
		w.Header().Set("Cache-Control", "no-store")
		var poll struct {
			AgentID string `json:"agent_id"`
			Healthy bool   `json:"control_ok"`
		}
		bodyObject(w, r, &poll, []string{"agent_id", "control_ok"})
		if !agentPattern.MatchString(poll.AgentID) || !textLength(poll.AgentID, 1, 100) {
			invalid("agent_id")
		}
		address := bridgeAgentAddress(r)
		return a.withStore(func() any {
			now := nowSeconds()
			jobs := []row{}
			a.s.transaction(func() {
				old := a.s.one("SELECT * FROM bridge_observers WHERE id=?", poll.AgentID)
				if old != nil && (!poll.Healthy || now-num(old["last_seen"]) > controlFreshSeconds) {
					a.s.exec("DELETE FROM bridge_probes WHERE leg='upstream' AND agent_id=?", poll.AgentID)
				}
				a.s.exec(`INSERT INTO bridge_observers(id,last_seen,healthy,address) VALUES (?,?,?,?)
 ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen,healthy=excluded.healthy,address=excluded.address`, poll.AgentID, now, poll.Healthy, address)
				if poll.Healthy {
					jobs = a.s.bridgeJobs("upstream", poll.AgentID, now, false)
				}
			})
			return row{"jobs": jobs, "bridge_batch_results": true}
		})
	})
	a.route("POST /api/bridge/result", "agent", func(w http.ResponseWriter, r *http.Request) any {
		var data struct {
			AgentID string `json:"agent_id"`
			Leg     string `json:"leg"`
			JobID   string `json:"job_id"`
			Reason  string `json:"reason"`
		}
		bodyObject(w, r, &data, []string{"agent_id", "leg", "job_id", "reason"})
		if !validBridgeObservation(data.Leg, data.Reason) {
			invalid("result")
		}
		return a.withStore(func() any {
			return row{"accepted": a.s.recordBridgeObservation(data.AgentID, data.JobID, data.Leg, data.Reason, nowSeconds())}
		})
	})
	a.route("POST /api/bridge/results", "agent", func(w http.ResponseWriter, r *http.Request) any {
		var data struct {
			AgentID string              `json:"agent_id"`
			Results []map[string]string `json:"results"`
		}
		bodyObject(w, r, &data, []string{"agent_id", "results"})
		if !agentPattern.MatchString(data.AgentID) || !textLength(data.AgentID, 1, 100) {
			invalid("agent_id")
		}
		if len(data.Results) < 1 || len(data.Results) > maxBridgeJobs {
			invalid("results")
		}
		for _, result := range data.Results {
			if len(result) != 3 || !textLength(result["job_id"], 1, 128) || !validBridgeObservation(result["leg"], result["reason"]) {
				invalid("results")
			}
		}
		return a.withStore(func() any {
			accepted := 0
			a.s.transaction(func() {
				now := nowSeconds()
				for _, result := range data.Results {
					if a.s.recordBridgeObservation(data.AgentID, result["job_id"], result["leg"], result["reason"], now) {
						accepted++
					}
				}
			})
			return row{"accepted": accepted}
		})
	})
}

func validBridgeObservation(leg, reason string) bool {
	return oneOf(leg, "ingress", "upstream", "direct_node") &&
		oneOf(reason, "ok", "timeout", "connection_refused", "connection_failed", "control_unhealthy", "unexpected_reply")
}

func (s *Store) recordBridgeObservation(agentID, jobID, leg, reason string, now float64) bool {
	outcome := "failure"
	switch reason {
	case "ok":
		outcome = "success"
	case "control_unhealthy":
		outcome = "unknown"
	}
	result := s.exec(`UPDATE bridge_probes SET checked=?,outcome=?,reason=?,job_id=NULL,lease_until=NULL
 WHERE job_id=? AND leg=? AND agent_id=? AND lease_until>?`, now, outcome, reason, jobID, leg, agentID, now)
	n, err := result.RowsAffected()
	mustErr(err)
	return n == 1
}

func (s *Store) addBridgeViews(targets []row, pool row, agents []row) {
	if len(targets) == 0 {
		return
	}
	var defaults row
	if pool["profile"] != nil {
		profile := s.profile(pool)
		transport := "tcp"
		if profile.Protocol == "hysteria2" {
			transport = "udp"
		}
		defaults = row{"port": profile.Port, "transport": transport}
	}
	byID := map[string]row{}
	for _, target := range targets {
		byID[str(target["id"])] = target
		if defaults != nil {
			target["bridge_defaults"] = defaults
		}
	}
	now := nowSeconds()
	type source struct{ targetID, agentID, leg string }
	observations := map[source]row{}
	for _, cfg := range s.all(`SELECT b.*,o.last_seen,o.healthy FROM bridge_configs b JOIN targets t ON t.id=b.target_id
 LEFT JOIN bridge_observers o ON o.id=b.agent_id WHERE t.pool_id=?`, pool["id"]) {
		target := byID[str(cfg["target_id"])]
		if target == nil {
			continue
		}
		online := cfg["last_seen"] != nil && now-num(cfg["last_seen"]) <= controlFreshSeconds
		bridgeIP := cfg["bridge_ip"]
		if bridgeIP == nil {
			bridgeIP = target["ip"]
		}
		target["bridge"] = row{"agent_id": cfg["agent_id"], "bridge_ip": bridgeIP, "server_ip": cfg["server_ip"], "server_port": cfg["server_port"], "ingress_port": cfg["ingress_port"], "transport": cfg["transport"], "observer_online": online, "observer_healthy": online && truth(cfg["healthy"]), "ingress": []row{}, "direct_node": []row{}, "upstream": nil}
	}
	for _, probe := range s.all(`SELECT d.* FROM bridge_probes d JOIN targets t ON t.id=d.target_id WHERE t.pool_id=? ORDER BY d.agent_id`, pool["id"]) {
		target := byID[str(probe["target_id"])]
		bridge, ok := target["bridge"].(row)
		if !ok {
			continue
		}
		item := row{"agent_id": probe["agent_id"], "outcome": probe["outcome"], "reason": probe["reason"], "checked_at": nil, "fresh": false}
		if probe["checked"] != nil {
			item["checked_at"] = iso(fromSeconds(num(probe["checked"])))
			item["fresh"] = now-num(probe["checked"]) < max(float64(leaseSeconds), 3*num(pool["interval_seconds"]))
		}
		if probe["leg"] == "upstream" {
			item["fresh"] = truth(item["fresh"]) && truth(bridge["observer_healthy"])
			bridge["upstream"] = item
		} else {
			observations[source{str(probe["target_id"]), str(probe["agent_id"]), str(probe["leg"])}] = item
		}
	}
	for _, target := range targets {
		bridge, ok := target["bridge"].(row)
		if !ok {
			continue
		}
		for _, agent := range agents {
			if !directEnabled(agent) {
				continue
			}
			id := str(agent["id"])
			for _, leg := range []string{"ingress", "direct_node"} {
				item := observations[source{str(target["id"]), id, leg}]
				if item == nil {
					item = row{"agent_id": id, "outcome": nil, "reason": nil, "checked_at": nil, "fresh": false}
				}
				minVersion := 9
				if leg == "direct_node" {
					minVersion = 10
				}
				switch {
				case now-num(agent["last_seen"]) > controlFreshSeconds:
					item["fresh"], item["reason"] = false, "offline"
				case !agentVersionAtLeast(str(agent["version"]), minVersion):
					item["fresh"], item["reason"] = false, "agent_update_required"
				case !directReady(agent):
					item["fresh"], item["reason"] = false, "control_unhealthy"
				}
				bridge[leg] = append(bridge[leg].([]row), item)
			}
		}
	}
}
