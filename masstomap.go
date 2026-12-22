// Command masstomap feeds masscan results to nmap for service detection and
// merges everything into a single nmap report.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const (
	version        = "1.0.1"
	defaultScripts = "http-title,http-server-header,http-open-proxy,http-methods,http-headers,ssl-cert"
)

type options struct {
	report, output string
	scripts, extra string
	threads, batch int
	minRate        int
	maxPorts       int
	retries        int
	hostTimeout    time.Duration
	convertOnly    bool
	full, json     bool
	fresh, verbose bool
	nmap           string // resolved binary
	privileged     bool
}

func main() {
	log.SetFlags(log.Ltime)
	var opt options
	var showVersion bool
	alias(func(n string) {
		flag.StringVar(&opt.report, n, "", "masscan `report`, format is auto-detected (\"-\" reads stdin)")
	}, "m", "masscan")
	alias(func(n string) { flag.StringVar(&opt.output, n, "scanreport", "base `name` of the output files") }, "o", "nmap-output")
	alias(func(n string) {
		flag.StringVar(&opt.scripts, n, defaultScripts, "comma-separated NSE `scripts`, empty disables them")
	}, "sl", "script-list")
	alias(func(n string) { flag.IntVar(&opt.threads, n, 8, "nmap processes running at the same time") }, "t", "threads")
	alias(func(n string) {
		flag.BoolVar(&opt.convertOnly, n, false, "only write the ip:ports list, without running nmap")
	}, "n", "noscan")
	alias(func(n string) { flag.BoolVar(&opt.verbose, n, false, "print every nmap command") }, "v", "verbose")
	flag.IntVar(&opt.batch, "b", 16, "maximum hosts per nmap process, grouped by identical ports")
	flag.IntVar(&opt.minRate, "r", 200, "nmap --min-rate, 0 disables it")
	flag.IntVar(&opt.maxPorts, "max-ports", 0, "skip hosts with more open ports than this, 0 disables it")
	flag.DurationVar(&opt.hostTimeout, "host-timeout", 0, "give up on a host after this long, 0 disables it")
	flag.IntVar(&opt.retries, "retries", 1, "extra attempts for a failed nmap run")
	flag.BoolVar(&opt.full, "full", false, "deeper and slower scan: adds -A --version-all")
	flag.BoolVar(&opt.json, "json", false, "also write the services as JSON lines")
	flag.StringVar(&opt.extra, "nmap-args", "", "extra nmap `arguments`, separated by spaces")
	flag.BoolVar(&opt.fresh, "fresh", false, "ignore results of an interrupted run and scan everything again")
	flag.BoolVar(&showVersion, "version", false, "print version")
	flag.Parse()

	if showVersion {
		fmt.Println("masstomap", version)
		return
	}
	if err := validate(opt); err != nil {
		fmt.Fprintln(os.Stderr, "masstomap:", err)
		fmt.Fprintln(os.Stderr, "Usage: masstomap -m <masscan report> [-o <output base>] [options]")
		flag.PrintDefaults()
		os.Exit(2)
	}
	opt.privileged = os.Geteuid() == 0

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, opt); err != nil {
		fmt.Fprintln(os.Stderr, "masstomap:", err)
		os.Exit(1)
	}
}

func alias(register func(string), names ...string) {
	for _, name := range names {
		register(name)
	}
}

// Options masstomap sets by itself, so a second value would break the run.
var reservedArg = regexp.MustCompile(`^(-o[ANXGSM]|-p([0-9TUS-]|$)|-iL|-iR|-6|--resume|--append-output)`)

func validate(opt options) error {
	switch {
	case opt.report == "":
		return errors.New("a masscan report (-m) is required")
	case flag.NArg() > 0:
		return fmt.Errorf("unexpected argument %q", flag.Arg(0))
	case opt.output == "":
		return errors.New("-o cannot be empty")
	case opt.threads < 1 || opt.batch < 1:
		return errors.New("-t and -b must be at least 1")
	case opt.minRate < 0 || opt.maxPorts < 0 || opt.retries < 0 || opt.hostTimeout < 0:
		return errors.New("-r, -retries, -max-ports and -host-timeout cannot be negative")
	}
	for _, arg := range strings.Fields(opt.extra) {
		if reservedArg.MatchString(arg) {
			return fmt.Errorf("%s cannot be used in -nmap-args, masstomap controls it", arg)
		}
	}
	return nil
}

func run(ctx context.Context, opt options) error {
	hosts, err := readReport(opt.report)
	if err != nil {
		return fmt.Errorf("reading %s: %w", opt.report, err)
	}
	hosts, skipped := limitPorts(hosts, opt.maxPorts)
	if skipped > 0 {
		log.Printf("skipped %d hosts with more than %d open ports", skipped, opt.maxPorts)
	}
	list := opt.report + ".new"
	if opt.report == "-" {
		list = opt.output + ".new"
	}
	if err := writeAtomic(list, func(w io.Writer) error { return writeList(w, hosts) }); err != nil {
		return err
	}
	log.Printf("%d hosts loaded, list saved to %s", len(hosts), list)
	if opt.convertOnly {
		return nil
	}

	if opt.nmap, err = exec.LookPath("nmap"); err != nil {
		return errors.New("nmap not found in PATH")
	}
	if !opt.privileged {
		var dropped int
		hosts, dropped = dropUDP(hosts)
		log.Print("not running as root: using a TCP connect scan")
		if dropped > 0 {
			log.Printf("warning: UDP ports of %d hosts were ignored, nmap needs root to scan them", dropped)
		}
	}
	if len(hosts) == 0 {
		log.Print("nothing to scan")
		return nil
	}

	parts, err := filepath.Abs(opt.output + ".parts")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(parts, 0o755); err != nil {
		return err
	}
	jobs := plan(hosts, opt, parts)
	failed := scan(ctx, jobs, opt)
	if ctx.Err() != nil {
		return fmt.Errorf("interrupted, partial results are in %s: %s to resume", parts, rerunHint(opt))
	}

	var done []job
	for _, j := range jobs {
		if j.complete() {
			done = append(done, j)
		}
	}
	if len(done) == 0 {
		return errors.New("every nmap run failed, no report was written")
	}
	stats, err := mergeReports(done, opt.output, failed > 0, opt.json)
	if err != nil {
		return fmt.Errorf("merging reports: %w (partial results are in %s)", err, parts)
	}
	log.Printf("%d hosts and %d open ports in %s.nmap.{xml,txt,grepable} and %s.fprint", stats.hosts, stats.open, opt.output, opt.output)
	if stats.timedOut > 0 {
		log.Printf("warning: %d hosts hit -host-timeout and have incomplete results", stats.timedOut)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d nmap runs failed, the report is partial: %s to retry only those", failed, len(jobs), rerunHint(opt))
	}
	for _, j := range jobs {
		j.remove()
	}
	os.Remove(parts) // fails harmlessly when anything else is in there
	return nil
}

// rerunHint tells how to continue. Repeating -fresh would discard the results.
func rerunHint(opt options) string {
	if opt.fresh {
		return "run the same command without -fresh"
	}
	return "run the same command"
}

// writeAtomic replaces path only after everything was written.
func writeAtomic(path string, write func(io.Writer) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // no-op after the rename
	if err := errors.Join(write(f), f.Chmod(0o644), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
