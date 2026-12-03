package netrec

import "time"

// Forebear is one process up the chain of what started another, as the
// record saw it.
type Forebear struct {
	PID   uint32
	Image string // its program's full path; the file name alone if the record wasn't told the path
	Start time.Time
	Exit  time.Time // zero: still running, as far as the record knows
	// CmdLine is its command line where the record kept it (a COM
	// surrogate's: see Record.SawCommandLine), "" otherwise.
	CmdLine string
}

// Lineage lists what started the process pid that started at start: its
// parent, grandparent… (at most depth), as the record saw them start, those
// that have exited since too. It's how a program is judged by what started
// it once that has exited (a fake app that starts a signed Java on its jar
// and closes: issue #101), where the running processes no longer say.
//
// It never guesses. The list ends where the record can't be sure who the
// parent was: it didn't hear the process start; it has no process with the
// parent's PID that was running when the child started (it started later,
// or had exited before: someone else's PID); or one whose exit it may have
// missed (it wasn't running, or lost reports, in between), or more than one.
// Where Windows numbered the processes (see proc.seq), the numbers must
// match. Knowing less is fine; naming the wrong program never is.
func (r *Record) Lineage(pid uint32, start time.Time, depth int) []Forebear {
	if start.IsZero() || depth <= 0 {
		return nil
	}
	out, whole := r.lineage(pid, start, depth)
	if whole {
		return out
	}
	// Windows hands its reports over about once a second: a process that
	// started a moment ago (a Java a fake app started, reading the bait at
	// once) may not have reached the record yet. Once only, and only then:
	// it's worth a short wait, never for something long gone.
	r.mu.Lock()
	catchUp, now := r.catchUp, r.now()
	r.mu.Unlock()
	if catchUp == nil || now.Sub(start) > lateReports || !catchUp(lineageWait) {
		return out
	}
	out, _ = r.lineage(pid, start, depth)
	return out
}

// lateReports is how long after a process started its start (or its
// parent's) may still be on its way to the record; lineageWait is how long
// Lineage waits for that, at most.
const (
	lateReports = 10 * time.Second
	lineageWait = 1500 * time.Millisecond
)

// lineage is Lineage from what has reached the record; whole is false when
// the list ended before it reached a process that started from nothing
// ABA can see (PID 0) or depth.
func (r *Record) lineage(pid uint32, start time.Time, depth int) (out []Forebear, whole bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var cur *proc
	for _, p := range r.procs[pid] {
		if !p.start.IsZero() && near(p.start, start) {
			cur = p
		}
	}
	if cur == nil {
		return nil, false
	}
	for len(out) < depth {
		if cur.ppid == 0 || cur.ppid == cur.pid {
			return out, true
		}
		p := r.parentOf(cur)
		if p == nil {
			return out, false
		}
		img := p.path
		if img == "" {
			img = p.image
		}
		out = append(out, Forebear{PID: p.pid, Image: img, Start: p.start, Exit: p.exit, CmdLine: p.cmdline})
		cur = p
	}
	return out, true
}

// parentOf is the process that started c, if the record can tell for sure
// (nil if not).
func (r *Record) parentOf(c *proc) *proc {
	var found *proc
	for _, p := range r.procs[c.ppid] {
		if p == c || p.start.IsZero() || p.start.After(c.start) {
			continue // never heard to start, or started after its "child": not it
		}
		if c.parentSeq != 0 && p.seq != 0 {
			if p.seq != c.parentSeq {
				continue
			}
			return p // Windows' own number for it: no doubt
		}
		switch {
		case !p.exit.IsZero():
			if p.exit.Before(c.start) {
				continue // had exited before the child started
			}
		case !r.heardThrough(p, c.start):
			// No exit on record, but the record may have missed it: a
			// process long gone whose PID the real parent had.
			return nil
		}
		if found != nil {
			return nil // two of them: can't tell
		}
		found = p
	}
	return found
}

// heardThrough reports whether the record, running unbroken, would have
// heard p exit had it exited before t: it knew p was running in its current
// run (it saw p start, or found it running when it began) and lost nothing
// from then until t.
func (r *Record) heardThrough(p *proc, t time.Time) bool {
	if r.began.IsZero() || p.seen.Before(r.began) {
		return false // (seen running only before the record last began)
	}
	from := p.start
	if from.Before(r.began) {
		from = r.began
	}
	for _, l := range r.lapses {
		if !l.To.Before(from.Add(-sameStart)) && !l.From.After(t) {
			return false
		}
	}
	return true
}

// StartOf is the process pid that was running at at, as the record saw it:
// its start, and its program (full path where the record was told it). ok
// is false where the record can't say for sure: it never heard that
// process start, or more than one process of that PID may have been
// running then.
func (r *Record) StartOf(pid uint32, at time.Time) (start time.Time, image string, ok bool) {
	if start, image, ok = r.startOf(pid, at); ok {
		return
	}
	// (What happened a moment ago may not have reached the record yet: see
	// Lineage. reg.exe's start and exit come about a second after it set a
	// value.)
	r.mu.Lock()
	catchUp, now := r.catchUp, r.now()
	r.mu.Unlock()
	if catchUp == nil || now.Sub(at) > lateReports || !catchUp(lineageWait) {
		return
	}
	return r.startOf(pid, at)
}

func (r *Record) startOf(pid uint32, at time.Time) (start time.Time, image string, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var found *proc
	for _, p := range r.procs[pid] {
		if p.start.IsZero() || p.start.After(at.Add(sameStart)) {
			continue // never heard to start, or started after
		}
		if !p.exit.IsZero() && p.exit.Before(at.Add(-sameStart)) {
			continue // had exited before
		}
		if p.exit.IsZero() && !r.heardThrough(p, at) {
			return time.Time{}, "", false // may have exited unheard: another may have had the PID
		}
		if found != nil {
			return time.Time{}, "", false
		}
		found = p
	}
	if found == nil {
		return time.Time{}, "", false
	}
	img := found.path
	if img == "" {
		img = found.image
	}
	return found.start, img, true
}
