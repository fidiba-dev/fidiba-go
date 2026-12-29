package fidiba

// What the SDK's own requests to ingest share: redirects that are not followed, answers read within a limit, waits that
// ingest asks for, and one line in the app's log when ingest stops answering and one when it answers again.

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
)

const (
	maxWait    = 5 * time.Minute        // the longest wait taken from a Retry-After header
	againAfter = 200 * time.Millisecond // pause before a request that failed is made a second time
)

// newIngestClient has its own transport: the SDK's I/O is never recorded, even if the app wraps http.DefaultTransport.
func newIngestClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{Proxy: proxyFor, MaxIdleConnsPerHost: 2, IdleConnTimeout: 90 * time.Second,
			OnProxyConnectResponse: func(_ context.Context, _ *url.URL, _ *http.Request, res *http.Response) error {
				if res.StatusCode != http.StatusOK {
					return proxyRefused(res.StatusCode)
				}
				return nil
			}},
		Timeout: 10 * time.Second,
		// Following a redirect would take the key, or the records, to another address.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// proxyFor is the environment's proxy for a request. net/http uses none for localhost, but knows it only in small letters.
func proxyFor(req *http.Request) (*url.URL, error) {
	if strings.EqualFold(req.URL.Hostname(), "localhost") {
		return nil, nil
	}
	return http.ProxyFromEnvironment(req)
}

// proxyRefused is the status a proxy answered with when it was asked for a connection to ingest.
type proxyRefused int

func (status proxyRefused) Error() string {
	return fmt.Sprintf("the proxy that HTTPS_PROXY names refused the connection (HTTP %d)", int(status))
}

// retryAfter is how long a Retry-After header asks to wait (seconds only, as ingest sends it); 0 when it does not say.
func retryAfter(h http.Header) time.Duration {
	n, err := strconv.ParseUint(strings.TrimSpace(h.Get("Retry-After")), 10, 32)
	if err != nil {
		return 0
	}
	return min(time.Duration(n)*time.Second, maxWait)
}

func isRedirect(status int) bool {
	return status >= 300 && status < 400 && status != http.StatusNotModified
}

// originOf is the address to name in the app's log: a URL can hold a password.
func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil && (strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://")) {
		return "ingest"
	}
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return "an address without http:// or https://"
	}
	origin := u.Scheme + "://" + u.Host
	return origin[:min(len(origin), 200)] // a redirect's can be of any length
}

func redirectMessage(raw string, res *http.Response) string {
	to := ""
	if l := res.Header.Get("Location"); strings.Contains(l, "://") {
		to = " to " + originOf(l)
	}
	return fmt.Sprintf("%s answered with a redirect%s (HTTP %d), which is not followed because the key would go with it: set FIDIBA_ENDPOINT, or the exporter's URL if this is your own backend, to the final address; nothing is sent until then", originOf(raw), to, res.StatusCode)
}

// why a request failed, for the app's log: never an error's own text, which can hold what the request was made with (the
// key, a password in the URL) or what came back.
func why(err error) string {
	var ne net.Error
	var errno syscall.Errno
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var proxy proxyRefused
	switch {
	case errors.As(err, &proxy):
		return proxy.Error()
	case errors.As(err, &ne) && ne.Timeout():
		return "no answer in time"
	case errors.As(err, &errno):
		return errno.Error()
	case errors.As(err, &dns):
		return "the name could not be looked up"
	case errors.As(err, &cert):
		return "its certificate could not be verified"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "the connection was closed before the answer"
	}
	return "the request could not be made: check the address and the key"
}

// say writes a line to the app's log.
func say(format string, args ...any) {
	line := "[fidiba] " + strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, fmt.Sprintf(format, args...))
	if log.Writer() == stdErr {
		log.New(stderr{}, log.Prefix(), log.Flags()).Print(line)
	} else {
		log.Print(line)
	}
}

// stdErr is the file the standard logger starts with: an app can give os.Stderr another one.
var stdErr = os.Stderr

// stderr is standard error as it is for any other file: when nobody reads it any more, os.Stderr ends the process (it
// raises SIGPIPE), and a line of the SDK's must not be what stops the app.
type stderr struct{}

func (stderr) Write(p []byte) (n int, err error) {
	c, err := stdErr.SyscallConn() // fails once the app has closed it, when its number may be another file's
	if err != nil {
		return 0, err
	}
	if e := c.Write(func(uintptr) bool { n, err = syscall.Write(syscall.Stderr, p); return true }); e != nil {
		return 0, e
	}
	return n, err
}

// typeAndPlace names what the SDK's own code panicked with, for the app's log. Never its text, which can quote what was
// being masked. The function that recovered it calls this.
func typeAndPlace(p any) string {
	pcs := make([]uintptr, 32)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	for panicked, more := false, true; more; {
		var f runtime.Frame
		f, more = frames.Next()
		if strings.HasPrefix(f.Function, "runtime.") {
			panicked = panicked || f.Function == "runtime.gopanic"
		} else if panicked {
			return fmt.Sprintf("%T at %s:%d", p, filepath.Base(f.File), f.Line)
		}
	}
	return fmt.Sprintf("%T", p)
}

// quiet is how long after an outage was told another one like it is told: ingest can come and go for hours.
const quiet = 10 * time.Minute

// trouble is what is wrong between the SDK and ingest, so that the app's log says once when it starts and once when it
// is over. Settings and exports can fail for the same reason: it is told once for both, and is over when both work.
type trouble struct {
	mu sync.Mutex
	// open is what is wrong by channel (settings, export): unreachable, key, redirect or refused. Refused is a batch
	// that ingest will not take, which is dropped.
	open map[string]string
	// told: the kinds that are open and have a line in the log. quietUntil: when a kind may have another one.
	told       map[string]bool
	quietUntil map[string]time.Time
	said       bool // since it was last over
}

func (t *trouble) begins(channel, kind, message string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.open == nil {
		t.open, t.told, t.quietUntil = map[string]string{}, map[string]bool{}, map[string]time.Time{}
	}
	t.open[channel] = kind
	maps.DeleteFunc(t.told, func(k string, _ bool) bool { return !slices.Contains(slices.Collect(maps.Values(t.open)), k) })
	now := time.Now()
	if t.told[kind] || now.Before(t.quietUntil[kind]) {
		return
	}
	t.told[kind], t.quietUntil[kind], t.said = true, now.Add(quiet), true
	say("%s", message)
}

func (t *trouble) ends(channel string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.open[channel]; !ok {
		return
	}
	if delete(t.open, channel); len(t.open) > 0 {
		return
	}
	clear(t.told)
	if t.said {
		say("the connection works again")
	}
	t.said = false
}
