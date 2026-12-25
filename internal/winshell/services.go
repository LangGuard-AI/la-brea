package winshell

import (
	"slices"
	"strings"
)

// Service is a service a host runs besides the stock ones: a persona's own (a role's SQL Server)
// or one a deployment seed adds (world/vary.go). PID is its process in Procs.
type Service struct {
	Name    string `yaml:"name" json:"name"`
	Display string `yaml:"display" json:"display"`
	PID     int    `yaml:"pid" json:"pid"`
}

// services are the stock services and the host's own, by name, and whether each runs: sc,
// net start and Get-Service all list these, so they agree with the processes tasklist shows.
func (h *Host) services() (list [][3]string, running map[string]bool) {
	list, running = allServices(h.AppLocker)
	if len(h.Services) == 0 {
		return list, running
	}
	for _, s := range h.Services {
		if !slices.ContainsFunc(list, func(o [3]string) bool { return strings.EqualFold(o[0], s.Name) }) {
			list = append(list, [3]string{s.Name, s.Display, "10"})
		}
		running[s.Name] = true
	}
	slices.SortFunc(list, func(a, b [3]string) int { return strings.Compare(strings.ToLower(a[0]), strings.ToLower(b[0])) })
	return list, running
}

// servicePID is the process of one of the host's own services, 0 for a stock one.
func (h *Host) servicePID(name string) int {
	for _, s := range h.Services {
		if strings.EqualFold(s.Name, name) {
			return s.PID
		}
	}
	return 0
}
