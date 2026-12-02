package service

import (
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

var plantingWaiting sync.Mutex

// plantWaiting plants the baits macOS didn't let setup plant (baits.Wait,
// issue #102) as soon as it lets the service: once the service has Full
// Disk Access (mayPlantWaiting). Asked by every health check and when the
// service starts watching (Full Disk Access just switched on). It reports
// whether it planted any (the configuration and the baits were reloaded).
func (s *server) plantWaiting() bool {
	plantingWaiting.Lock()
	defer plantingWaiting.Unlock()
	s.mu.Lock()
	cfg, sec := s.cfg, s.secrets
	s.mu.Unlock()
	if cfg == nil {
		return false
	}
	if st, err := config.LoadState(); err != nil || len(st.Waiting) == 0 || !s.mayPlantWaiting() {
		return false
	}
	var planted, failed []string
	config.UpdateState(func(st *config.State) error {
		g := baits.GenFromPersona(st.Persona)
		st.Persona = g.Persona()
		if sec != nil {
			for _, t := range sec.Canary.Tokens {
				g.Canary[t.Kind] = t.Data
			}
		}
		planted, failed = baits.PlantWaiting(st, cfg, g, time.Now())
		return nil
	})
	for _, f := range failed {
		s.log.Printf("a bait that waited for macOS wasn't planted: %s", f)
	}
	if len(planted) == 0 {
		return false
	}
	s.log.Printf("planted the baits macOS didn't let setup make: %s", strings.Join(planted, ", "))
	if err := s.reload(); err != nil {
		s.log.Printf("reload after planting waiting baits: %v", err)
	}
	return true
}
