package rules

import (
	"strconv"
	"strings"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// Fields has the values of an event by their WES path. A field that is unset or
// empty is missing.
type Fields map[string]string

const (
	attrsPrefix = "attrs."
	trustPath   = attrsPrefix + "source_trust"
	queryPath   = "http.query"
	httpPath    = "http.path"

	containerID   = "container.id"
	containerName = "container.name"

	classPrefix   = "EVENT_CLASS_"
	outcomePrefix = "AUTH_OUTCOME_"
)

// paths has how to read each field that an event has.
var paths = map[string]func(ev *synapsev1.Event) string{
	"class":        func(ev *synapsev1.Event) string { return word(ev.GetClass().String(), classPrefix) },
	"auth.service": func(ev *synapsev1.Event) string { return ev.GetAuth().GetService() },
	"auth.method":  func(ev *synapsev1.Event) string { return ev.GetAuth().GetMethod() },
	"auth.outcome": func(ev *synapsev1.Event) string {
		return word(ev.GetAuth().GetOutcome().String(), outcomePrefix)
	},
	"src.ip":          func(ev *synapsev1.Event) string { return ev.GetSrc().GetIp() },
	"via.ip":          func(ev *synapsev1.Event) string { return ev.GetVia().GetIp() },
	"user.name":       func(ev *synapsev1.Event) string { return ev.GetUser().GetName() },
	"process.exe":     func(ev *synapsev1.Event) string { return ev.GetProcess().GetExe() },
	"process.cmdline": func(ev *synapsev1.Event) string { return ev.GetProcess().GetCmdline() },
	"file.path":       func(ev *synapsev1.Event) string { return ev.GetFile().GetPath() },
	"http.method":     func(ev *synapsev1.Event) string { return ev.GetHttp().GetMethod() },
	httpPath:          func(ev *synapsev1.Event) string { return ev.GetHttp().GetPath() },
	"http.status": func(ev *synapsev1.Event) string {
		if s := ev.GetHttp().GetStatus(); s != 0 {
			return strconv.FormatUint(uint64(s), 10)
		}
		return ""
	},
	"http.user_agent": func(ev *synapsev1.Event) string { return ev.GetHttp().GetUserAgent() },
	containerID:       func(ev *synapsev1.Event) string { return ev.GetContainer().GetId() },
	containerName:     func(ev *synapsev1.Event) string { return ev.GetContainer().GetName() },
	"container.image": func(ev *synapsev1.Event) string { return ev.GetContainer().GetImage() },
}

// word returns an enum value as rules write it, or "" if it is unspecified.
func word(s, prefix string) string {
	if s = strings.TrimPrefix(s, prefix); s == "UNSPECIFIED" {
		return ""
	}
	return strings.ToLower(s)
}

func knownPath(path string) bool {
	return paths[path] != nil || path == queryPath || strings.HasPrefix(path, attrsPrefix)
}

// FieldsOf returns the fields of an event. path and query are those of the
// request as a whole, of which the event has only the start and nothing. If path
// is empty, that of the event is taken.
func FieldsOf(ev *synapsev1.Event, path, query string) Fields {
	f := make(Fields, 12)
	set := func(path, v string) {
		if v != "" {
			f[path] = v
		}
	}
	for p, get := range paths {
		set(p, get(ev))
	}
	for k, v := range ev.GetAttrs() {
		set(attrsPrefix+k, v)
	}
	set(httpPath, path)
	set(queryPath, query)
	return f
}
