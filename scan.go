package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// job is one nmap run: hosts that share the same open ports.
type job struct {
	hosts []host
	args  []string // everything but the output options
	base  string   // output path without extension
}

// Extensions written by nmap -oA.
const (
	extXML  = ".xml"
	extText = ".nmap"
	extGrep = ".gnmap"
)

// plan groups hosts with identical ports, so nmap scans them in parallel
// inside one process instead of starting one process per host.
func plan(hosts []host, opt options, dir string) []job {
	var jobs []job
	open := map[string]int{} // group key -> job still accepting hosts
	for _, h := range hosts {
		key := portSpec(h) + strconv.FormatBool(h.addr.Is6())
		i, ok := open[key]
		if !ok || len(jobs[i].hosts) >= opt.batch {
			i = len(jobs)
			jobs = append(jobs, job{})
			open[key] = i
		}
		jobs[i].hosts = append(jobs[i].hosts, h)
	}
	for i := range jobs {
		jobs[i].args = nmapArgs(jobs[i].hosts, opt)
		// The name depends on the full command, so changing any option or
		// target never reuses an old result.
		sum := sha256.Sum256([]byte(strings.Join(jobs[i].args, "\x00")))
		jobs[i].base = filepath.Join(dir, hex.EncodeToString(sum[:12]))
	}
	return jobs
}

func nmapArgs(hosts []host, opt options) []string {
	h := hosts[0]
	args := []string{"-n", "-Pn", "-sV", "--open"}
	if len(h.tcp) > 0 {
		if opt.privileged {
			args = append(args, "-sS")
		} else {
			args = append(args, "-sT")
		}
	}
	if len(h.udp) > 0 {
		args = append(args, "-sU")
	}
	if h.addr.Is6() {
		args = append(args, "-6")
	}
	if opt.full {
		args = append(args, "-A", "--version-all")
	}
	if opt.scripts != "" {
		args = append(args, "--script="+opt.scripts)
	}
	if opt.minRate > 0 {
		args = append(args, "--min-rate="+strconv.Itoa(opt.minRate))
	}
	if opt.hostTimeout > 0 {
		args = append(args, "--host-timeout="+strconv.FormatInt(opt.hostTimeout.Milliseconds(), 10)+"ms")
	}
	args = append(args, strings.Fields(opt.extra)...)
	args = append(args, "-p", portSpec(h))
	for _, h := range hosts {
		args = append(args, h.addr.String())
	}
	return args
}

// portSpec formats ports for nmap -p: "T:80,443,8000-8010,U:53".
func portSpec(h host) string {
	var parts []string
	if len(h.tcp) > 0 {
		parts = append(parts, "T:"+portRanges(h.tcp))
	}
	if len(h.udp) > 0 {
		parts = append(parts, "U:"+portRanges(h.udp))
	}
	return strings.Join(parts, ",")
}

// portRanges collapses consecutive ports: a host with all ports open would
// otherwise exceed the operating system's argument size limit.
func portRanges(ports []uint16) string {
	var b strings.Builder
	for i := 0; i < len(ports); {
		j := i
		for j+1 < len(ports) && ports[j+1] == ports[j]+1 {
			j++
		}
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(int(ports[i])))
		if j > i {
			b.WriteByte('-')
			b.WriteString(strconv.Itoa(int(ports[j])))
		}
		i = j + 1
	}
	return b.String()
}

func (j job) String() string {
	name := j.hosts[0].addr.String()
	if n := len(j.hosts) - 1; n > 0 {
		name += fmt.Sprintf(" and %d more", n)
	}
	return name
}

// complete reports whether nmap finished this job successfully.
func (j job) complete() bool {
	f, err := os.Open(j.base + extXML)
	if err != nil {
		return false
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil {
		return false
	} else if info.Size() > 1024 {
		if _, err := f.Seek(-1024, io.SeekEnd); err != nil {
			return false
		}
	}
	tail, err := io.ReadAll(f)
	return err == nil && bytes.Contains(tail, []byte(`exit="success"`)) && bytes.Contains(tail, []byte("</nmaprun>"))
}

func (j job) remove() {
	for _, ext := range []string{extXML, extText, extGrep} {
		os.Remove(j.base + ext)
	}
}

func (j job) run(ctx context.Context, opt options) error {
	// nmap expands strftime sequences in file names.
	out := strings.ReplaceAll(j.base, "%", "%%")
	args := append([]string{"-oA", out}, j.args...)
	if opt.verbose {
		log.Print("nmap ", strings.Join(args, " "))
	}
	cmd := exec.CommandContext(ctx, opt.nmap, args...)
	detach(cmd)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil && !j.complete() {
		err = errors.New("nmap wrote an incomplete report")
	}
	if err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			err = fmt.Errorf("%w: %s", err, strings.ReplaceAll(msg, "\n", " | "))
		}
	}
	return err
}

// scan runs the pending jobs and returns how many failed.
func scan(ctx context.Context, jobs []job, opt options) int {
	var pending []job
	for _, j := range jobs {
		if opt.fresh || !j.complete() {
			j.remove()
			pending = append(pending, j)
		}
	}
	if resumed := len(jobs) - len(pending); resumed > 0 {
		log.Printf("resuming: %d of %d nmap runs were already done", resumed, len(jobs))
	}
	log.Printf("%d nmap runs to do, %d at a time", len(pending), min(opt.threads, len(pending)))

	began := time.Now()
	var failed, finished atomic.Int32
	var wg sync.WaitGroup
	queue := make(chan job)
	for range min(opt.threads, len(pending)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range queue {
				start := time.Now()
				err := j.run(ctx, opt)
				for try := 0; err != nil && try < opt.retries && ctx.Err() == nil; try++ {
					log.Printf("%s failed, trying again: %v", j, err)
					err = j.run(ctx, opt)
				}
				if ctx.Err() != nil {
					return
				}
				n := finished.Add(1)
				if err != nil {
					failed.Add(1)
					log.Printf("[%d/%d] %s failed: %v", n, len(pending), j, err)
					continue
				}
				left := time.Since(began) / time.Duration(n) * time.Duration(len(pending)-int(n))
				log.Printf("[%d/%d] %s done in %s, about %s left", n, len(pending), j, time.Since(start).Round(time.Second), left.Round(time.Second))
			}
		}()
	}
feed:
	for _, j := range pending {
		select {
		case queue <- j:
		case <-ctx.Done():
			break feed
		}
	}
	close(queue)
	wg.Wait()
	return int(failed.Load())
}
