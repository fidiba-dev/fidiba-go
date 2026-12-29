package fidiba

// Requests something else recorded, such as a HAR file, added to a local corpus. This is for the Fidiba CLI
// (`fidiba capture --har`), and changes with it: an app has no use for it.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"time"
)

// ImportedRequest is one request and its answer as another tool recorded them, unmasked.
type ImportedRequest struct {
	Service   string // names the source, and starts the exchange's id
	StartedAt time.Time
	Duration  time.Duration

	Method        string
	URL           string
	RequestHeader map[string][]string
	RequestBody   []byte

	Status         int
	ResponseHeader map[string][]string
	ResponseBody   []byte
}

// DefaultMaxBodyBytes is how much of a body is kept, of an imported request as of the ones the SDK records. The rest of a
// larger one is cut off.
const DefaultMaxBodyBytes = 256 << 10

// Importer masks requests other tools recorded exactly as the SDK masks its own. It is for the Fidiba CLI only.
type Importer struct{ s *sdkState }

// NewImporter returns an importer with p added to the default rules. Its pseudonyms are those of recordings kept only on
// this machine (algorithms.md 8.6).
func NewImporter(p Policy) *Importer {
	key, version, _ := localKey(os.Getenv("FIDIBA_PSEUDONYM_KEY"))
	s := &sdkState{cfg: &config{mode: ModeRecord}}
	s.keys.Store(&keyState{key: key, redactor: NewRedactor(key, p, true), version: version})
	return &Importer{s}
}

// Exchange returns x as an exchange (sdks/spec/recording.schema.json), masked. It has no effects: they were not recorded.
// Its id is a hash of what is returned, so that importing the same request again gives the same id. A body that cannot
// be masked is left out (`body_dropped`), and a request that cannot be masked at all is an error.
func (im *Importer) Exchange(x ImportedRequest) (id string, line []byte, err error) {
	defer func() {
		if recover() != nil { // what failed is not said: it may quote the request
			id, line, err = "", nil, errors.New("the request could not be masked")
		}
	}()
	ks := im.s.keys.Load()
	u, err := url.Parse(x.URL)
	if err != nil {
		return "", nil, errors.New("the request's URL is not valid") // the parser's error quotes it
	}
	if u.User != nil { // masked, it makes an address that nothing can replay
		u.User = nil
		x.URL = u.String()
	}
	start := func(body []byte) []byte { return body[:min(len(body), DefaultMaxBodyBytes)] }
	c := &captured{
		startedAt: x.StartedAt, method: x.Method, url: x.URL, route: ks.redactor.RouteTemplate(u.EscapedPath()), status: x.Status,
		reqHeader: x.RequestHeader, reqBody: start(x.RequestBody), reqBytes: len(x.RequestBody), reqEnded: true,
		resHeader: x.ResponseHeader, resBody: start(x.ResponseBody), resBytes: len(x.ResponseBody),
	}
	kind := ""
	if x.Status >= 500 {
		kind = "status_5xx"
		c.failure = &failure{kind, fmt.Sprintf("HTTP %d", x.Status), nil}
	}
	ct := first(x.RequestHeader, "content-type")
	fp := fingerprint(c.method, c.route, c.url, c.reqBody, ct, c.status, nil, kind, nil)
	ex := im.s.build(ks, &exchange{}, c, fp, "record", float64(x.Duration)/float64(time.Millisecond), c.route, ct)
	ex.Service = x.Service
	b, err := json.Marshal(ex)
	if err != nil {
		return "", nil, errors.New("the request could not be masked")
	}
	sum := sha256.Sum256(b)
	ex.ExchangeID = x.Service + "-" + hex.EncodeToString(sum[:8])
	line, err = json.Marshal(ex)
	return ex.ExchangeID, line, err
}
