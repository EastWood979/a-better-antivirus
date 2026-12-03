// Package provenance answers "who made this program, and does the operating
// system vouch for that?". The severity and trust logic is built on the
// answer: stealers are almost always programs nobody vouches for.
//
// Each operating system has its own way of knowing, in provenance_<os>.go:
//
//   - Windows: the Authenticode code signature (embedded or from a catalog).
//   - macOS: the code signature (codesign), Signer being the developer.
//   - Linux: there are no code signatures. The nearest thing is a file that an
//     installed package owns, in a folder only root can write to; Signer would
//     be the package or its vendor.
//
// Whatever the source, the rest of ABA only reads Result: Valid means "the
// operating system vouches for this file", Signer says for whom.
package provenance

// Result of checking a program file.
type Result struct {
	Signed  bool   `json:"signed"`            // claims a maker at all (has a signature)
	Valid   bool   `json:"valid"`             // and the operating system vouches for it (chain + hash verified)
	Signer  string `json:"signer,omitempty"`  // who: the publisher's display name
	Catalog bool   `json:"catalog,omitempty"` // Windows: signed through a system catalog, not in the file
	// ID is the program's own name inside its signature, on macOS (its
	// signing identifier: com.microsoft.VSCode). The signature covers it,
	// so it can't be changed without breaking the signature, unlike the
	// file's name. Empty elsewhere, and for code nobody vouches for.
	ID    string `json:"id,omitempty"`
	Error string `json:"error,omitempty"`
	// Unknown: it couldn't be checked, for a reason the program itself
	// had no hand in (Unchecked says which): not vouched for, but no sign
	// it isn't either. A file the program kept ABA from checking (holding
	// it, a link, a stream, a file it deleted or made unreadable) isn't
	// Unknown: that's taken as no signature at all (Error says why).
	Unknown bool `json:"unknown,omitempty"`
	// Unchecked is why it's Unknown (one of the Unchecked* words).
	Unchecked string `json:"unchecked,omitempty"`
}

// Why a file's signature is Unknown.
const (
	// UncheckedSlow: checking it took too long (a slow or busy disk, a
	// cold cache, a very big file).
	UncheckedSlow = "slow"
	// UncheckedBusy: ABA had too many other files under way to look at
	// it (some of them stuck): no reason to let it go, nor to hold the
	// lack of an answer against it.
	UncheckedBusy = "busy"
	// UncheckedError: ABA's own look failed (a bug, logged).
	UncheckedError = "error"
	// UncheckedBig: too big to check before the alert (checking means
	// reading all of it: a program padded to gigabytes isn't given the
	// seconds that takes). Never a pass, never the genuine app.
	UncheckedBig = "big"
	// UncheckedCloud: its contents are in the cloud, not on this PC.
	UncheckedCloud = "cloud"
	// UncheckedUnsupported: this system can't look at it safely.
	UncheckedUnsupported = "unsupported"
)

func (r Result) String() string { return describe(r) }

// NotItsDoing reports whether r is Unknown for a reason that says nothing
// about the file (a slow or busy disk, ABA too busy, ABA's own error): no
// reason to let it go, nor to hold it against a program where only an
// administrator could have put it, or the genuine app at home.
func (r Result) NotItsDoing() bool {
	switch r.Unchecked {
	case UncheckedSlow, UncheckedBusy, UncheckedError:
		return true
	}
	return false
}
