// Package ui is how conflux talks to a person.
package ui

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// Out and Errw are indirected so tests can capture them.
var (
	Out  io.Writer = os.Stdout
	Errw io.Writer = os.Stderr
	In   io.Reader = os.Stdin
)

// Printf writes to stdout.
func Printf(format string, a ...any) { fmt.Fprintf(Out, format, a...) }

// Println writes a line to stdout.
func Println(a ...any) { fmt.Fprintln(Out, a...) }

// Errf writes to stderr, prefixed, which is where every failure goes, and every warning:
// one that is not fatal reads the same, and says so in its words rather than its prefix.
func Errf(format string, a ...any) {
	fmt.Fprintf(Errw, "conflux: "+strings.TrimSuffix(format, "\n")+"\n", a...)
}

// Field prints one aligned "key  value" row, the shape anchorctl's own status uses.
func Field(key, value string) { fmt.Fprintf(Out, "  %-12s %s\n", key, value) }

// Until says how long is left before t, the way every expiry conflux prints does:
// "29d 23h", "5h", "40m", or "expired".
func Until(t time.Time) string {
	d := time.Until(t)
	if d < 0 {
		return "expired"
	}

	days, hours := int(d.Hours())/24, int(d.Hours())%24

	switch {
	case days > 0:
		return fmt.Sprintf("%dd %dh", days, hours)
	case hours > 0:
		return fmt.Sprintf("%dh", hours)
	default:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
}

// IsTerminal reports whether stdin is something a person is typing at. Used to
// decide between prompting and refusing: a prompt with no terminal to answer it is
// a boot service hung forever.
func IsTerminal() bool {
	f, ok := In.(*os.File)

	return ok && IsTerminalFile(f)
}

// reader buffers In, one reader per source: a reader made per question would buffer
// past the line it wanted, and the next question would lose what it read ahead.
var reader struct {
	src io.Reader
	buf *bufio.Reader
}

// Ask prints a prompt and reads one line. Returns io.EOF when input ends, which is
// what a caller uses to stop re-prompting rather than looping forever.
func Ask(prompt string) (string, error) {
	fmt.Fprint(Out, prompt)

	if reader.src != In {
		reader.src, reader.buf = In, bufio.NewReader(In)
	}

	line, err := reader.buf.ReadString('\n')
	if err != nil && (!errors.Is(err, io.EOF) || line == "") {
		return "", err
	}

	return strings.TrimSpace(line), nil
}

// Confirm asks a yes-or-no question that defaults to no.
//
// Defaulting to no, and treating anything that is not an explicit yes as no, because
// each thing conflux asks this about acts as soon as it is answered: reset and uninstall delete an
// identity that has no second copy anywhere, observe stops a running anchor, and update
// replaces the installed conflux with one tree's build in place of what may be the other's.
func Confirm(prompt string) bool {
	answer, err := Ask(prompt + " [y/N] ")
	if err != nil {
		return false
	}

	switch strings.ToLower(answer) {
	case "y", "yes":
		return true
	default:
		return false
	}
}

// withFD runs fn on f's raw descriptor via SyscallConn rather than f.Fd(), which would
// switch f into blocking mode and disable runtime polling and Close/deadline unblocking.
func withFD(f *os.File, fn func(uintptr)) error {
	rc, err := f.SyscallConn()
	if err != nil {
		return err
	}

	return rc.Control(fn)
}

// IsTerminalFile reports whether f is a terminal, asking the line discipline: /dev/null,
// a character device too, is not one.
func IsTerminalFile(f *os.File) bool {
	if f == nil {
		return false
	}

	var ok bool
	if err := withFD(f, func(fd uintptr) { ok = isTerminal(fd) }); err != nil {
		return false
	}

	return ok
}
