// package router contains a simple regex matching http router (not optimized/hardened/etc.).
package router

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

type Route struct {
	pattern *regexp.Regexp
	routes  []*Route
	handler http.HandlerFunc
}

func New() *Route {
	return &Route{
		pattern: regexp.MustCompile(""),
		routes:  []*Route{},
		handler: http.NotFoundHandler().ServeHTTP,
	}
}

func (r *Route) match(segment string) bool {
	return r.pattern.MatchString(segment)
}

func (r *Route) lookup(segment string) (*Route, bool) {
	for _, route := range r.routes {
		if route.match(segment) {
			return route, true
		}
	}
	return nil, false
}

func (r *Route) HandleFunc(pattern string, handler http.HandlerFunc) {
	path := strings.Trim(pattern, "/")
	if path == "" { // special case when targeting the root route
		r.handler = handler
		return
	}

	route := r
	for segment := range strings.SplitSeq(path, "/") {
		next, ok := route.lookup(segment)
		if ok {
			route = next
		} else {
			next = &Route{
				pattern: regexp.MustCompile(fmt.Sprintf("^%s$", segment)),
				routes:  []*Route{},
				handler: http.NotFoundHandler().ServeHTTP,
			}
			route.routes = append(route.routes, next)
			route = next
		}
	}
	route.handler = handler
}

func (rt *Route) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.Trim(r.URL.Path, "/")
	route := rt
	for segment := range strings.SplitSeq(path, "/") {
		next, ok := route.lookup(segment)
		if !ok {
			break
		}
		route = next
	}
	route.handler.ServeHTTP(w, r)
}
