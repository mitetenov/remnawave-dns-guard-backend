package guard

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type eventCursor struct {
	CreatedAt string `json:"created_at"`
	ID        string `json:"id"`
}

func (s *Store) initializeEventIndexes() {
	s.exec("CREATE INDEX IF NOT EXISTS events_by_time_and_id ON events(created_at, id)")
	s.exec("CREATE INDEX IF NOT EXISTS events_by_target_and_time ON events(target_id, created_at, id)")
	s.exec("CREATE INDEX IF NOT EXISTS events_by_pool_and_time ON events(pool_id, created_at, id)")
	// The reconciler looks for pending DNS work every second.
	s.exec("CREATE INDEX IF NOT EXISTS targets_pending_dns ON targets(dns_next_retry) WHERE dns_action IS NOT NULL")
	s.exec("DROP INDEX IF EXISTS events_by_time")
}

func decodeEventCursor(value string) eventCursor {
	var cursor eventCursor
	if len(value) > 1024 {
		invalid("cursor")
	}
	payload, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || json.Unmarshal(payload, &cursor) != nil || cursor.ID == "" {
		invalid("cursor")
	}
	if _, err := time.Parse(time.RFC3339Nano, cursor.CreatedAt); err != nil {
		invalid("cursor")
	}
	return cursor
}

func (a *App) eventsRoute(_ http.ResponseWriter, r *http.Request) any {
	params := r.URL.Query()
	limit := 100
	if values, ok := params["limit"]; ok {
		n, e := strconv.Atoi(values[0])
		if e != nil {
			invalid("request")
		}
		limit = max(1, min(n, 500))
	}
	paginated := params.Get("paginated") == "1"
	if value := params.Get("paginated"); value != "" && value != "0" && !paginated {
		invalid("paginated")
	}
	conditions := []string{}
	args := []any{}
	for _, key := range []string{"level", "type", "pool_id", "target_id"} {
		if values, ok := params[key]; ok {
			conditions = append(conditions, key+"=?")
			args = append(args, values[0])
		}
	}
	if values, ok := params["q"]; ok && values[0] != "" {
		if !textLength(values[0], 1, 200) {
			invalid("q")
		}
		// LIKE is case-insensitive for ASCII only; event messages are ASCII.
		pattern := strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(values[0])
		conditions = append(conditions, `message LIKE ? ESCAPE '\'`)
		args = append(args, "%"+pattern+"%")
	}
	for _, bound := range []struct{ key, op string }{{"since", ">="}, {"until", "<"}} {
		if values, ok := params[bound.key]; ok && values[0] != "" {
			moment, err := time.Parse(time.RFC3339Nano, values[0])
			if err != nil {
				invalid(bound.key)
			}
			conditions = append(conditions, "created_at"+bound.op+"?")
			args = append(args, iso(moment))
		}
	}
	if params.Has("cursor") {
		if !paginated {
			invalid("cursor")
		}
		cursor := decodeEventCursor(params.Get("cursor"))
		conditions = append(conditions, "(created_at,id)<(?,?)")
		args = append(args, cursor.CreatedAt, cursor.ID)
	}
	query := "SELECT * FROM events"
	if len(conditions) > 0 {
		query += " WHERE " + strings.Join(conditions, " AND ")
	}
	query += " ORDER BY created_at DESC,id DESC LIMIT ?"
	queryLimit := limit
	if paginated {
		queryLimit++
	}
	args = append(args, queryLimit)
	events := a.s.read(query, args...)
	if !paginated {
		return events
	}
	var next any
	if len(events) > limit {
		events = events[:limit]
		last := events[len(events)-1]
		cursor := eventCursor{CreatedAt: str(last["created_at"]), ID: str(last["id"])}
		payload, err := json.Marshal(cursor)
		mustErr(err)
		next = base64.RawURLEncoding.EncodeToString(payload)
	}
	return row{"events": events, "next_cursor": next}
}
