package testutil

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

// MetricsScraper fetches a Prometheus exposition-format /metrics endpoint
// and parses it well enough for assertions: metric families with names,
// help text, and samples (name + optional labels + value). It intentionally
// avoids pulling in the full prometheus/common parser; the companion only
// needs counters, gauges, and histograms asserted by name/label/value.
type MetricsScraper struct {
	url string
}

// NewMetricsScraper targets the given /metrics URL
// (e.g. server.URL + "/metrics").
func NewMetricsScraper(url string) *MetricsScraper {
	return &MetricsScraper{url: url}
}

// MetricSample is one exposition sample line, e.g.
// `oidc_requests_total{status="401",client="c1"} 3`.
type MetricSample struct {
	// Name is the metric family name without suffix for histograms
	// (`oidc_request_duration_seconds_bucket` stays as written).
	Name   string
	Labels map[string]string
	Value  float64
}

// MetricFamily groups samples sharing a base name, plus the HELP/TYPE
// metadata lines if present.
type MetricFamily struct {
	Name    string
	Help    string
	Type    string
	Samples []MetricSample
}

// Scrape fetches and parses the endpoint. Non-200 responses are an error.
func (s *MetricsScraper) Scrape() ([]MetricFamily, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, s.url, nil)
	if err != nil {
		return nil, fmt.Errorf("testutil: build scrape request %s: %w", s.url, err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("testutil: scrape %s: %w", s.url, err)
	}
	defer resp.Body.Close() //nolint:errcheck // best-effort close in test helper
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("testutil: scrape %s: status %d", s.url, resp.StatusCode)
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("testutil: scrape %s: read body: %w", s.url, err)
	}
	return ParseMetrics(string(raw))
}

// MustScrape is Scrape but fails the test on error.
func (s *MetricsScraper) MustScrape(t *testing.T) []MetricFamily {
	t.Helper()
	fams, err := s.Scrape()
	if err != nil {
		t.Fatalf("testutil: %v", err)
	}
	return fams
}

// ParseMetrics parses Prometheus text exposition format (version 0.0.4):
// comment/HELP/TYPE lines, then `name{labels} value [timestamp]` samples.
// Histograms contribute one family per series suffix as written.
func ParseMetrics(text string) ([]MetricFamily, error) {
	families := make(map[string]*MetricFamily)
	var order []string

	get := func(name string) *MetricFamily {
		if f, ok := families[name]; ok {
			return f
		}
		f := &MetricFamily{Name: name}
		families[name] = f
		order = append(order, name)
		return f
	}

	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			if strings.HasPrefix(line, "# HELP ") {
				parts := strings.SplitN(strings.TrimPrefix(line, "# HELP "), " ", 2)
				if len(parts) >= 1 {
					get(strings.TrimSpace(parts[0])).Help = strings.TrimSpace(parts[1])
				}
			} else if strings.HasPrefix(line, "# TYPE ") {
				parts := strings.SplitN(strings.TrimPrefix(line, "# TYPE "), " ", 2)
				if len(parts) >= 1 {
					get(strings.TrimSpace(parts[0])).Type = strings.TrimSpace(parts[1])
				}
			}
			continue
		}

		sample, err := parseSampleLine(line)
		if err != nil {
			return nil, fmt.Errorf("testutil: parse metrics: %w", err)
		}
		f := get(sample.Name)
		f.Samples = append(f.Samples, sample)
	}

	out := make([]MetricFamily, 0, len(order))
	for _, name := range order {
		out = append(out, *families[name])
	}
	return out, nil
}

func parseSampleLine(line string) (MetricSample, error) {
	s := MetricSample{Labels: map[string]string{}}

	// Split off the label block, if any.
	var rest string
	if i := strings.IndexByte(line, '{'); i >= 0 {
		j := strings.IndexByte(line[i:], '}')
		if j < 0 {
			return s, fmt.Errorf("unbalanced labels in %q", line)
		}
		s.Name = line[:i]
		labels := line[i+1 : i+j]
		rest = line[i+j+1:]
		for _, pair := range splitLabelPairs(labels) {
			k, v, ok := strings.Cut(pair, "=")
			if !ok {
				return s, fmt.Errorf("bad label pair %q in %q", pair, line)
			}
			v = strings.TrimSpace(v)
			if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
				v = unescapeLabelValue(v[1 : len(v)-1])
			}
			s.Labels[strings.TrimSpace(k)] = v
		}
	} else {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			return s, fmt.Errorf("empty sample line")
		}
		s.Name = fields[0]
		rest = strings.Join(fields[1:], " ")
	}

	valueStr := strings.TrimSpace(rest)
	// Drop an optional trailing timestamp.
	if i := strings.LastIndexAny(valueStr, " \t"); i >= 0 {
		if _, err := strconv.ParseInt(strings.TrimSpace(valueStr[i+1:]), 10, 64); err == nil {
			valueStr = strings.TrimSpace(valueStr[:i])
		}
	}
	v, err := strconv.ParseFloat(valueStr, 64)
	if err != nil {
		return s, fmt.Errorf("bad value %q in %q", valueStr, line)
	}
	s.Value = v
	return s, nil
}

// splitLabelPairs splits on commas that are not inside quoted values.
func splitLabelPairs(s string) []string {
	var pairs []string
	var cur strings.Builder
	inQuote := false
	for _, r := range s {
		switch {
		case r == '"':
			inQuote = !inQuote
			cur.WriteRune(r)
		case r == ',' && !inQuote:
			if strings.TrimSpace(cur.String()) != "" {
				pairs = append(pairs, strings.TrimSpace(cur.String()))
			}
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	if strings.TrimSpace(cur.String()) != "" {
		pairs = append(pairs, strings.TrimSpace(cur.String()))
	}
	return pairs
}

func unescapeLabelValue(s string) string {
	r := strings.NewReplacer(`\"`, `"`, `\\`, `\`, `\n`, "\n")
	return r.Replace(s)
}

// --- assertion helpers ---

// Sample finds the first sample of the named metric whose labels are a
// superset of wantLabels (pass nil to ignore labels). Returns the value and
// whether it was found.
func Sample(families []MetricFamily, name string, wantLabels map[string]string) (float64, bool) {
	for _, f := range families {
		if f.Name != name {
			continue
		}
		for _, s := range f.Samples {
			match := true
			for k, v := range wantLabels {
				if s.Labels[k] != v {
					match = false
					break
				}
			}
			if match {
				return s.Value, true
			}
		}
	}
	return 0, false
}

// MustSample is Sample but fails the test when the sample is missing.
func MustSample(t *testing.T, families []MetricFamily, name string, wantLabels map[string]string) float64 {
	t.Helper()
	v, ok := Sample(families, name, wantLabels)
	if !ok {
		t.Fatalf("testutil: metric %s with labels %v not found in %d families", name, wantLabels, len(families))
	}
	return v
}

// HasMetric reports whether any family with the given name exists.
func HasMetric(families []MetricFamily, name string) bool {
	for _, f := range families {
		if f.Name == name {
			return true
		}
	}
	return false
}

// MustHaveMetric is HasMetric but fails the test when absent.
func MustHaveMetric(t *testing.T, families []MetricFamily, name string) {
	t.Helper()
	if !HasMetric(families, name) {
		t.Fatalf("testutil: metric family %s not present in scrape", name)
	}
}

// ValueAtLeast fails the test unless the named metric exists with value >= min.
func ValueAtLeast(t *testing.T, families []MetricFamily, name string, wantLabels map[string]string, min float64) float64 {
	t.Helper()
	v := MustSample(t, families, name, wantLabels)
	if v < min {
		t.Fatalf("testutil: metric %s %v = %v, want >= %v", name, wantLabels, v, min)
	}
	return v
}
