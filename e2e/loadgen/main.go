// Command loadgen is the deterministic load generator for the TC-NFR-01
// performance-budget check (stdlib only, no dependencies).
//
// It drives concurrent HTTP POSTs to one target URL with a fixed JSON body
// and an Authorization header, for a fixed duration with a fixed worker
// count, and prints percentile latency and throughput as JSON.
//
// Usage:
//
//	loadgen -url http://host:port/v1/chat/completions \
//	  -auth "Bearer ..." -workers 8 -duration 20s -rps 160
//
// With -rps > 0 each worker paces itself at rps/workers requests per second
// (open-loop-ish pacing via a ticker); with -rps 0 every worker loops
// back-to-back (closed loop). Request latencies are recorded
// client-observed (full request -> response body read).
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type result struct {
	Latency time.Duration
	Status  int
	Err     string
}

func main() {
	url := flag.String("url", "", "target URL (required)")
	auth := flag.String("auth", "", "Authorization header value")
	body := flag.String("body", `{"model":"gpt-4o","messages":[{"role":"user","content":"ping"}]}`, "request body")
	contentType := flag.String("content-type", "application/json", "Content-Type header")
	workers := flag.Int("workers", 8, "concurrent workers")
	duration := flag.Duration("duration", 20*time.Second, "test duration")
	rps := flag.Float64("rps", 0, "total target requests per second across workers (0 = max rate)")
	timeout := flag.Duration("timeout", 5*time.Second, "per-request timeout")
	warmup := flag.Duration("warmup", 2*time.Second, "warmup duration; its samples are discarded")
	flag.Parse()

	if *url == "" {
		log.Fatal("loadgen: -url is required")
	}
	if *workers <= 0 {
		*workers = 1
	}

	client := &http.Client{
		Timeout: *timeout,
		Transport: &http.Transport{
			MaxIdleConns:        *workers * 4,
			MaxIdleConnsPerHost: *workers * 4,
			MaxConnsPerHost:     0,
			IdleConnTimeout:     30 * time.Second,
		},
	}
	payload := []byte(*body)

	var (
		wg        sync.WaitGroup
		stop      = make(chan struct{})
		samples   = make([]time.Duration, 0, 1<<20)
		samplesMu sync.Mutex
		count     atomic.Int64
		errCount  atomic.Int64
		statusMu  sync.Mutex
		statuses  = map[int]int{}
	)

	record := func(r result) {
		samplesMu.Lock()
		samples = append(samples, r.Latency)
		samplesMu.Unlock()
		if r.Err != "" {
			errCount.Add(1)
			return
		}
		count.Add(1)
		statusMu.Lock()
		statuses[r.Status]++
		statusMu.Unlock()
	}

	worker := func(ratePerWorker float64) {
		defer wg.Done()
		var ticker *time.Ticker
		if ratePerWorker > 0 {
			interval := time.Duration(float64(time.Second) / ratePerWorker)
			ticker = time.NewTicker(interval)
			defer ticker.Stop()
		}
		for {
			select {
			case <-stop:
				return
			default:
			}
			start := time.Now()
			req, err := http.NewRequest(http.MethodPost, *url, bytes.NewReader(payload))
			if err != nil {
				record(result{Err: err.Error()})
			} else {
				req.Header.Set("Content-Type", *contentType)
				if *auth != "" {
					req.Header.Set("Authorization", *auth)
				}
				resp, err := client.Do(req)
				if err != nil {
					record(result{Latency: time.Since(start), Err: err.Error()})
				} else {
					_, _ = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					record(result{Latency: time.Since(start), Status: resp.StatusCode})
				}
			}
			if ticker != nil {
				<-ticker.C
			}
		}
	}

	// Warmup phase (samples recorded but then dropped).
	var warmWG sync.WaitGroup
	warmStop := make(chan struct{})
	go func() {
		time.Sleep(*warmup)
		close(warmStop)
	}()
	for i := 0; i < *workers; i++ {
		warmWG.Add(1)
		go func() {
			defer warmWG.Done()
			for {
				select {
				case <-warmStop:
					return
				default:
				}
				req, err := http.NewRequest(http.MethodPost, *url, bytes.NewReader(payload))
				if err == nil {
					req.Header.Set("Content-Type", *contentType)
					if *auth != "" {
						req.Header.Set("Authorization", *auth)
					}
					if resp, err := client.Do(req); err == nil {
						_, _ = io.Copy(io.Discard, resp.Body)
						resp.Body.Close()
					}
				}
				time.Sleep(50 * time.Millisecond)
			}
		}()
	}
	warmWG.Wait()

	// Timed measurement phase.
	var ratePerWorker float64
	if *rps > 0 {
		ratePerWorker = *rps / float64(*workers)
	}
	for i := 0; i < *workers; i++ {
		wg.Add(1)
		go worker(ratePerWorker)
	}
	time.Sleep(*duration)
	close(stop)
	wg.Wait()

	samplesMu.Lock()
	dur := make([]time.Duration, len(samples))
	copy(dur, samples)
	samplesMu.Unlock()
	sort.Slice(dur, func(i, j int) bool { return dur[i] < dur[j] })

	out := map[string]any{
		"url":            *url,
		"workers":        *workers,
		"rps_target":     *rps,
		"duration_s":     duration.Seconds(),
		"requests":       len(dur),
		"errors":         errCount.Load(),
		"throughput_rps": float64(len(dur)) / duration.Seconds(),
	}
	statusMu.Lock()
	out["statuses"] = statuses
	statusMu.Unlock()
	if len(dur) > 0 {
		pct := func(p float64) float64 {
			idx := int(p * float64(len(dur)-1))
			return float64(dur[idx].Microseconds()) / 1000.0
		}
		out["latency_ms"] = map[string]float64{
			"min": pct(0),
			"p50": pct(0.50),
			"p95": pct(0.95),
			"p99": pct(0.99),
			"max": pct(1),
		}
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
}
