package service

// The Defender watch in the service (package defblind): it runs alongside
// the bait watch, takes the writers Windows names from the Security log
// (4657, 4663) and from event tracing (WMI-Activity, in the network
// record's session), and hands each change, with its writer, to the
// engine.

import (
	"context"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/defblind"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/etw"
	"github.com/vulnix0x4/a-better-antivirus/internal/evtlog"
	"github.com/vulnix0x4/a-better-antivirus/internal/netrec"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// wmiActivity is Microsoft-Windows-WMI-Activity (see defblind.ParseWMICall).
var wmiActivity = windows.GUID{Data1: 0x1418EF04, Data2: 0xB0B4, Data3: 0x4623, Data4: [8]byte{0xBF, 0x7E, 0xD7, 0x4A, 0xB4, 0x7B, 0xBD, 0xAA}}

// initDefenderWatch makes the watch, and puts WMI-Activity's calls into the
// network record's session (before it starts).
func (s *server) initDefenderWatch() {
	s.blind = &defblind.Watcher{OnFound: s.onBlind, Verify: s.verifyFile, Logf: s.log.Printf}
	netrec.AddTap(netrec.Tap{
		Provider: etw.Provider{GUID: wmiActivity, Level: 4, EventIDs: []uint16{defblind.WMIActivityEvent}},
		On:       func(e *etw.EventRecord) { s.blind.NoteWMI(e.Time(), e.Data()) },
	})
}

// startDefenderWatch starts it (with the bait watch).
func (s *server) startDefenderWatch(ctx context.Context) {
	if problem, _ := defblind.EnsureAudit(true); problem != "" {
		s.log.Printf("defender watch: %s", problem)
	}
	s.blind.Run(ctx)
}

// blindEvent takes a Security log event for the watch, and reports whether
// it was one (then it's dealt with).
func (s *server) blindEvent(ev *evtlog.Event) bool {
	if ev.ID == 4657 {
		s.blind.NoteRegistry(ev.Time, ev.Data)
		return true
	}
	return false
}

// blindAccess takes an audited file access, and reports whether it was in a
// browser's install folder (then it's dealt with).
func (s *server) blindAccess(oa *evtlog.ObjectAccess) bool {
	return s.blind.NoteFile(oa.Time, oa.ObjectName, oa.ProcessName, oa.ProcessID, oa.AccessMask)
}

// onBlind hands a change the watch found to the engine.
func (s *server) onBlind(f defblind.Found) {
	c := f.Change
	b := &detect.Blind{Kind: string(c.Kind), Key: c.Key, Target: c.Target, What: c.What, Setting: c.Setting,
		Blocked: c.Blocked, Strong: c.Strong(), Undo: f.Undo}
	oa := &detect.Access{Time: c.At, Op: detect.OpBlind, Blind: b}
	if f.Known {
		w := f.Writer
		b.How = w.How
		oa.PID, oa.Created, oa.Image = w.PID, w.Created, w.Image
		// The Security log doesn't say when the process started: if it's
		// gone (reg.exe is, at once), ABA's record of what started what may
		// still know which process had that PID then.
		if oa.Created == 0 {
			if t, err := procinfo.StartedAt(w.PID); err != nil || t.After(w.At.Add(time.Second)) {
				if start, img, ok := s.netRec.StartOf(w.PID, w.At); ok {
					oa.Created = toFileTime(start)
					if oa.Image == "" {
						oa.Image = img
					}
				}
			}
		} else if oa.Image == "" {
			if start, img, ok := s.netRec.StartOf(w.PID, w.At); ok && absDur(start.Sub(fromFileTime(oa.Created))) < time.Second {
				oa.Image = img
			}
		}
	}
	s.safe("defender watch", func() { s.eng.HandleAccess(oa) })
}

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// defenderHealth is the watch's line in the health check; it puts back
// its audit rules if something took them away, and says so.
func (s *server) defenderHealth(startup bool, add func(name string, ok bool, detail string)) {
	problem, repaired := defblind.EnsureAudit(startup)
	for part, why := range s.blind.Status() {
		if why != "" {
			if problem != "" {
				problem += "; "
			}
			problem += part + ": " + why
		}
	}
	if problem != "" {
		add("Defender watch", false, problem)
	} else {
		add("Defender watch", true, "on: exclusions, Defender switched off, browsers' password protection")
	}
	if repaired {
		s.eng.SystemAlert(alerts.KindAuditDisabled, config.TierWarn, "Something took away part of ABA's Defender watch",
			"Something turned off the auditing that tells ABA which program changes Defender's settings and the browsers' policies. It has been turned back on. Malware with admin rights does this; so do some 'optimizer' tools.", nil)
	}
}
