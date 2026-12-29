package fidiba

import (
	"cmp"
	"math"
	"slices"
	"strconv"
	"strings"
)

// Mode is the SDK mode.
type Mode string

const (
	ModeRecord     Mode = "record"     // staging and dev: every request, repeats sampled at 10%
	ModeProduction Mode = "production" // production: new shapes, failures and hourly samples; repeats counted
	ModeReplay     Mode = "replay"     // app-only diffs: dependency calls answered from FIDIBA_REPLAY_FILE
	ModeOff        Mode = "off"
)

// Exporter is an extra OTLP/HTTP endpoint the same records are fanned out to (e.g. Better Stack).
type Exporter struct {
	URL     string
	Headers map[string]string
}

// Options configures Init. Environment variables (FIDIBA_MODE, FIDIBA_KEY, FIDIBA_ENV, FIDIBA_SERVICE,
// FIDIBA_ENDPOINT, FIDIBA_SAMPLE, FIDIBA_REPLAY_FILE, FIDIBA_REPLAY_OUTPUT, FIDIBA_OUT, ...) override them.
type Options struct {
	// Mode defaults to off without a key; to production when Env is "production", or is not set and the key's
	// environment is production or not known yet; else to record.
	Mode     Mode
	Service  string // default FIDIBA_SERVICE, OTEL_SERVICE_NAME, then "app"
	Env      string // default FIDIBA_ENV; with neither, records say none and Fidiba uses the key's
	Key      string // source token (fdb_ing_...)
	Endpoint string // default https://ingest.fidiba.dev
	// Sample is the fraction of requests watched (default 1: every request).
	Sample float64
	// Routes maps path globs to watch rates, e.g. {"/health": 0}. Longer globs are tried first.
	Routes map[string]float64
	// Bodies turns body capture off when set to a pointer to false.
	Bodies *bool
	// RepeatSample is the chance a repeat of a known shape is sent in full (record 0.1, production 0.001).
	RepeatSample *float64
	// Policy adds to the default redaction rules. Redaction itself is always on.
	Policy Policy
	// Exporters fan records out to extra OTLP/HTTP endpoints. Records go to Fidiba unless NoFidiba is set.
	Exporters []Exporter
	NoFidiba  bool
	// ReplayFile (JSONL or a directory of *.jsonl) and ReplayOutput are for replay mode.
	ReplayFile   string
	ReplayOutput string
	// OutDir writes exchanges to <OutDir>/<service>-<date>.jsonl (CLI local mode).
	OutDir         string
	CommitSHA      string
	SlowMS         float64  // requests slower than this fail with kind "rule"
	Fail4xxRoutes  []string // path globs where 4xx counts as a failure of kind "rule"
	MaxBodyBytes   int      // per body, default 256 KiB
	QueueBytes     int      // export queue, default 16 MiB
	NoRemoteConfig bool
	Debug          bool
}

type config struct {
	mode                         Mode
	modeFromKey                  bool // neither a mode nor an environment is set: the key's environment decides
	service, env, key, endpoint  string
	sample                       float64
	routes                       [][2]any // glob, rate
	bodies                       bool
	repeatSample                 float64
	repeatSampleSet              bool
	policy                       Policy
	exporters                    []Exporter
	sendToFidiba                 bool
	replayFile, replayOutput     string
	outDir, commitSHA            string
	slowMS                       float64
	fail4xxRoutes                []string
	maxBodyBytes, queueBytes     int
	remoteConfig, debug, enabled bool
	pseudonymKey                 string
	jobPort                      string
	notSending                   string // why nothing is sent to Fidiba although the app seems to want it, for its log
	coverageDir                  string // replay mode: coverage lines go here (FIDIBA_COVERAGE_DIR)
	coverageRoot                 string // the app's source for coverage ("": the working directory)
}

// firstNonEmpty is the first of vals with something in it. A mounted secret, or a file of settings from Windows, ends in a
// line break.
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

func resolveConfig(o Options, lookup func(string) (string, bool)) (*config, error) {
	getenv := func(name string) string {
		v, _ := lookup(name)
		return firstNonEmpty(v)
	}
	c := &config{}
	c.key = firstNonEmpty(getenv("FIDIBA_KEY"), o.Key)
	c.env = firstNonEmpty(getenv("FIDIBA_ENV"), o.Env) // "" when nothing sets it: left out of everything sent
	c.mode = Mode(strings.ToLower(firstNonEmpty(getenv("FIDIBA_MODE"), string(o.Mode))))
	modeGiven := c.mode != ""
	switch c.mode {
	case "":
		switch {
		case c.key == "":
			c.mode = ModeOff
		case c.env == "production":
			c.mode = ModeProduction
		case c.env == "":
			// The key's environment decides (applyRemoteConfig). Until it is known, the careful one: a production
			// service that never set its environment must not be captured as staging is.
			c.mode, c.modeFromKey = ModeProduction, true
		default:
			c.mode = ModeRecord
		}
	case ModeRecord, ModeProduction, ModeReplay, ModeOff:
	default:
		// Like the other SDKs: a typo in the environment turns capture off instead of failing the app's start.
		say("unknown mode %q (record | replay | production | off); the SDK is off", c.mode)
		c.mode = ModeOff
	}
	c.service = firstNonEmpty(getenv("FIDIBA_SERVICE"), o.Service, getenv("OTEL_SERVICE_NAME"), "app")
	c.endpoint = strings.TrimRight(firstNonEmpty(getenv("FIDIBA_ENDPOINT"), o.Endpoint, "https://ingest.fidiba.dev"), "/")
	number := func(name string) (float64, bool) {
		f, err := strconv.ParseFloat(getenv(name), 64)
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	}
	c.sample = 1
	if o.Sample > 0 {
		c.sample = o.Sample
	}
	if f, ok := number("FIDIBA_SAMPLE"); ok {
		c.sample = f
	}
	c.sample = min(1, max(0, c.sample))
	for g, r := range o.Routes {
		c.routes = append(c.routes, [2]any{g, r})
	}
	sortRoutes(c.routes)
	c.bodies = o.Bodies == nil || *o.Bodies
	c.repeatSample = defaultRepeatSample(c.mode)
	if o.RepeatSample != nil {
		c.repeatSample, c.repeatSampleSet = *o.RepeatSample, true
	}
	if f, ok := number("FIDIBA_REPEAT_SAMPLE"); ok {
		c.repeatSample, c.repeatSampleSet = f, true
	}
	c.policy = o.Policy
	if slices.ContainsFunc(c.policy.Fields, func(f string) bool { return f != "" && !isField(f) }) {
		// Fails closed, as an invalid pattern does.
		say("policy: a field must be written as $.customer.tax_id, column:tax_id, header:x-internal or query:ref, and one is not: bodies are not recorded")
		c.policy.Patterns = []string{""}
	}
	for _, e := range o.Exporters {
		if e.URL = strings.TrimSpace(e.URL); e.URL != "" { // from a variable that is not set
			c.exporters = append(c.exporters, e)
		}
	}
	toFidiba := !o.NoFidiba // the app wants it, key or not
	if v := getenv("FIDIBA_EXPORTERS"); v != "" {
		c.exporters, toFidiba = nil, false
		for _, e := range strings.Split(v, ",") {
			e = strings.TrimSpace(e)
			if e == "fidiba" {
				toFidiba = true
			} else if e != "" {
				c.exporters = append(c.exporters, Exporter{URL: e})
			}
		}
	}
	c.sendToFidiba = toFidiba && c.key != ""
	c.replayFile = firstNonEmpty(getenv("FIDIBA_REPLAY_FILE"), o.ReplayFile)
	c.replayOutput = firstNonEmpty(getenv("FIDIBA_REPLAY_OUTPUT"), o.ReplayOutput)
	if c.mode == ModeReplay {
		c.coverageDir = getenv("FIDIBA_COVERAGE_DIR") // the only cost of coverage mode when it is off
		// The source the binary was built from: Go images rarely ship it, so the coverage runner mounts it
		// (FIDIBA_GO_SOURCE, which the other SDKs do not read); else the app root, else the working directory.
		c.coverageRoot = firstNonEmpty(getenv("FIDIBA_GO_SOURCE"), getenv("FIDIBA_APP_ROOT"))
	}
	c.outDir = firstNonEmpty(getenv("FIDIBA_OUT"), o.OutDir)
	c.commitSHA = firstNonEmpty(getenv("FIDIBA_COMMIT_SHA"), o.CommitSHA, getenv("GITHUB_SHA"))
	c.slowMS = o.SlowMS
	if f, ok := number("FIDIBA_SLOW_MS"); ok {
		c.slowMS = f
	}
	c.fail4xxRoutes = o.Fail4xxRoutes
	c.maxBodyBytes = DefaultMaxBodyBytes
	if o.MaxBodyBytes > 0 {
		c.maxBodyBytes = o.MaxBodyBytes
	}
	c.queueBytes = 16 << 20
	if o.QueueBytes > 0 {
		c.queueBytes = o.QueueBytes
	}
	c.remoteConfig = !o.NoRemoteConfig && c.key != "" && c.mode != ModeReplay
	c.debug = o.Debug
	if v := getenv("FIDIBA_DEBUG"); v != "" {
		c.debug = v == "1"
	}
	// Sampling and route rules apply per request (watched); sample 0 with route opt-ins is valid.
	c.enabled = c.mode != ModeOff
	// The API key travels in every export request: plain http only to a local endpoint.
	if c.sendToFidiba && !strings.HasPrefix(c.endpoint, "https://") && !isLocalhost(c.endpoint) {
		say("FIDIBA_ENDPOINT must be https:// (plain http only for localhost); nothing is sent to it")
		c.sendToFidiba = false
	}
	if c.key == "" {
		// Nobody sets one of these for an app that is not to use the SDK. Without any, it is off and says nothing.
		_, empty := lookup("FIDIBA_KEY")
		wanted := empty || getenv("FIDIBA_ENV") != "" || c.debug
		unset := "FIDIBA_KEY is not set"
		if empty {
			unset = "FIDIBA_KEY is empty"
		}
		other, where := "", " Make a source token on the Traffic and data page of the console and set it as FIDIBA_KEY."
		if getenv("FIDIBA_API_KEY") != "" {
			other = " FIDIBA_API_KEY is set, but the SDK reads FIDIBA_KEY."
		} else if strings.HasPrefix(getenv("FIDIBA_TOKEN"), "fdb_ing_") { // FIDIBA_TOKEN is the CLI's: only a source token in it is a mistake
			other, where = " FIDIBA_TOKEN holds a source token, but the SDK reads FIDIBA_KEY.", " Set it as FIDIBA_KEY instead."
		}
		if (c.mode == ModeRecord || c.mode == ModeProduction) && toFidiba && c.outDir == "" {
			c.notSending = unset + ", so nothing is sent to Fidiba." + other + where
		} else if !modeGiven && (other != "" || wanted || len(c.exporters) > 0) {
			c.notSending = "the SDK is off, because " + unset + "." + other + where
			if len(c.exporters) > 0 {
				c.notSending += " To send only to a backend of your own, set FIDIBA_MODE to record or production, and FIDIBA_PSEUDONYM_KEY."
			}
		}
	}
	c.pseudonymKey = getenv("FIDIBA_PSEUDONYM_KEY")
	c.jobPort = getenv("FIDIBA_JOB_PORT")
	return c, nil
}

// defaultRepeatSample is the chance a repeat is sent in full, when nothing sets it.
func defaultRepeatSample(m Mode) float64 {
	if m == ModeProduction {
		return 0.001
	}
	return 0.1
}

// sortRoutes orders globs from most to least specific (longest first), so the result does not depend on map order.
func sortRoutes(r [][2]any) {
	slices.SortFunc(r, func(a, b [2]any) int {
		g, h := a[0].(string), b[0].(string)
		return cmp.Or(cmp.Compare(len(h), len(g)), strings.Compare(g, h))
	})
}

// isField says whether a field of a policy is written in one of the forms that NewRedactor knows.
func isField(f string) bool {
	for _, form := range [...]string{"$.", "column:", "header:", "query:"} {
		if name, ok := strings.CutPrefix(f, form); ok {
			return name != "" || form == "$."
		}
	}
	return false
}
