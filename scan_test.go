package main

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The test binary doubles as a fake nmap when FAKE_NMAP is set to a directory
// where it logs its calls. A host listed in FAKE_NMAP_FAIL makes it fail.
func TestMain(m *testing.M) {
	if dir := os.Getenv("FAKE_NMAP"); dir != "" {
		fakeNmap(dir, os.Args[1:])
		return
	}
	os.Exit(m.Run())
}

func fakeNmap(dir string, args []string) {
	i := slices.Index(args, "-p")
	base, targets := args[1], args[i+2:]
	call, _ := os.CreateTemp(dir, "call")
	fmt.Fprint(call, strings.Join(args[2:], " "))
	call.Close()
	if os.Getenv("FAKE_NMAP_SLEEP") != "" {
		time.Sleep(time.Minute)
	}
	if fail := os.Getenv("FAKE_NMAP_FAIL"); fail != "" && slices.Contains(targets, fail) {
		fmt.Fprintln(os.Stderr, "simulated failure")
		os.Exit(1)
	}
	var x, n, g strings.Builder
	x.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE nmaprun>\n<!-- Nmap 7.95 scan initiated x as: nmap -->\n<nmaprun scanner=\"nmap\" args=\"nmap\" start=\"100\" startstr=\"x\" version=\"7.95\" xmloutputversion=\"1.05\">\n")
	n.WriteString("# Nmap 7.95 scan initiated x as: nmap\n")
	g.WriteString("# Nmap 7.95 scan initiated x as: nmap\n")
	for _, ip := range slices.Backward(targets) {
		fmt.Fprintf(&x, "<hosthint><address addr=\"%[1]s\" addrtype=\"ipv4\"/></hosthint>\n<host starttime=\"100\" endtime=\"110\"><status state=\"up\"/><address addr=\"%[1]s\" addrtype=\"ipv4\"/>\n<ports><port protocol=\"tcp\" portid=\"443\"><state state=\"open\"/><service name=\"http\" product=\"nginx &lt;x&gt;\" version=\"1.2\" tunnel=\"ssl\"/><script id=\"http-title\" output=\"A &amp; B\"/></port></ports></host>\n", ip)
		fmt.Fprintf(&n, "Nmap scan report for ptr.example.net (%s)\nHost is up.\n\nPORT    STATE SERVICE\n443/tcp open  ssl/http\n\n", ip)
		fmt.Fprintf(&g, "Host: %[1]s ()\tStatus: Up\nHost: %[1]s ()\tPorts: 443/open/tcp//ssl|http//nginx/\n", ip)
	}
	fmt.Fprintf(&x, "<runstats><finished time=\"110\" timestr=\"x\" summary=\"x\" elapsed=\"10\" exit=\"success\"/><hosts up=\"%[1]d\" down=\"0\" total=\"%[1]d\"/>\n</runstats>\n</nmaprun>\n", len(targets))
	n.WriteString("Service detection performed. Please report.\n# Nmap done at x -- 1 IP address\n")
	g.WriteString("# Nmap done at x -- 1 IP address\n")
	os.WriteFile(base+extText, []byte(n.String()), 0o644)
	os.WriteFile(base+extGrep, []byte(g.String()), 0o644)
	os.WriteFile(base+extXML, []byte(x.String()), 0o644)
}

type env struct {
	dir, calls string
	opt        options
}

func setup(t *testing.T, report string) env {
	t.Helper()
	e := env{dir: t.TempDir(), calls: t.TempDir()}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	if err := os.Symlink(self, filepath.Join(bin, "nmap")); err != nil {
		t.Skip(err)
	}
	t.Setenv("PATH", bin)
	t.Setenv("FAKE_NMAP", e.calls)
	path := filepath.Join(e.dir, "in.txt")
	if err := os.WriteFile(path, []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	e.opt = options{report: path, output: filepath.Join(e.dir, "out"), threads: 3, batch: 2, json: true}
	return e
}

func (e env) callCount(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir(e.calls)
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

func (e env) read(t *testing.T, suffix string) string {
	t.Helper()
	data, err := os.ReadFile(e.opt.output + suffix)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

const threeHosts = "open tcp 443 192.0.2.10 1\nopen tcp 443 192.0.2.2 1\nopen tcp 443 192.0.2.1 1\nopen tcp 80 192.0.2.3 1\n"

func TestRunMergesEverything(t *testing.T) {
	e := setup(t, threeHosts)
	if err := run(context.Background(), e.opt); err != nil {
		t.Fatal(err)
	}
	if n := e.callCount(t); n != 3 { // two batches for 443, one for 80
		t.Errorf("nmap ran %d times, want 3", n)
	}
	want := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.10"}

	var doc struct {
		Hosts []struct {
			Address struct {
				Addr string `xml:"addr,attr"`
			} `xml:"address"`
		} `xml:"host"`
		Stats struct {
			Hosts struct {
				Up int `xml:"up,attr"`
			} `xml:"hosts"`
		} `xml:"runstats"`
	}
	if err := xml.Unmarshal([]byte(e.read(t, ".nmap.xml")), &doc); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, h := range doc.Hosts {
		got = append(got, h.Address.Addr)
	}
	if !slices.Equal(got, want) || doc.Stats.Hosts.Up != 4 {
		t.Errorf("hosts = %v, up = %d", got, doc.Stats.Hosts.Up)
	}

	text := e.read(t, ".nmap.txt")
	if strings.Count(text, "Nmap scan report for") != 4 || strings.Count(text, "# Nmap") != 2 || strings.Contains(text, "Service detection performed") {
		t.Errorf("text report:\n%s", text)
	}
	if grep := e.read(t, ".nmap.grepable"); strings.Count(grep, "Ports:") != 4 || strings.Count(grep, "# Nmap") != 2 {
		t.Errorf("grepable report:\n%s", grep)
	}
	if fp := e.read(t, ".fprint"); !strings.HasPrefix(fp, "192.0.2.1:443:http:nginx <x>:1.2\n") {
		t.Errorf("fprint:\n%s", fp)
	}
	if js := e.read(t, ".jsonl"); !strings.Contains(js, `"tls":true`) || !strings.Contains(js, `"http-title":"A & B"`) {
		t.Errorf("json:\n%s", js)
	}
	if _, err := os.Stat(e.opt.output + ".parts"); !os.IsNotExist(err) {
		t.Error("partial results were left behind")
	}
}

func TestFailureKeepsResultsAndResumes(t *testing.T) {
	e := setup(t, threeHosts)
	e.opt.retries = 1
	t.Setenv("FAKE_NMAP_FAIL", "192.0.2.3")
	if err := run(context.Background(), e.opt); err == nil || !strings.Contains(err.Error(), "1 of 3") {
		t.Fatalf("error = %v", err)
	}
	if n := e.callCount(t); n != 4 {
		t.Errorf("nmap ran %d times, want 4 with the retry", n)
	}
	if x := e.read(t, ".nmap.xml"); strings.Count(x, "<host ") != 3 || !strings.Contains(x, `exit="error"`) {
		t.Errorf("partial report:\n%s", x)
	}
	t.Setenv("FAKE_NMAP_FAIL", "")
	if err := run(context.Background(), e.opt); err != nil {
		t.Fatal(err)
	}
	if n := e.callCount(t); n != 5 {
		t.Errorf("resuming ran nmap %d times in total, want 5", n)
	}
	if x := e.read(t, ".nmap.xml"); strings.Count(x, "<host ") != 4 {
		t.Errorf("final report:\n%s", x)
	}
}

func TestInterrupt(t *testing.T) {
	e := setup(t, threeHosts)
	t.Setenv("FAKE_NMAP_SLEEP", "1")
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := run(ctx, e.opt)
	if err == nil || !strings.Contains(err.Error(), "interrupted") {
		t.Errorf("error = %v", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Error("nmap was not stopped")
	}
	if _, err := os.Stat(e.opt.output + ".nmap.xml"); !os.IsNotExist(err) {
		t.Error("an interrupted run must not write a report")
	}
}

func TestFreshIsLeftOutOfTheResumeHint(t *testing.T) {
	e := setup(t, threeHosts)
	t.Setenv("FAKE_NMAP_FAIL", "192.0.2.3")
	e.opt.fresh = true
	err := run(context.Background(), e.opt)
	if err == nil || !strings.Contains(err.Error(), "without -fresh") {
		t.Fatalf("error = %v", err)
	}
	// Following the hint runs only the failed job.
	t.Setenv("FAKE_NMAP_FAIL", "")
	before := e.callCount(t)
	e.opt.fresh = false
	if err := run(context.Background(), e.opt); err != nil {
		t.Fatal(err)
	}
	if n := e.callCount(t) - before; n != 1 {
		t.Errorf("resuming ran nmap %d times, want 1", n)
	}
}

func TestPlan(t *testing.T) {
	ip := netip.MustParseAddr
	hosts := []host{
		{addr: ip("192.0.2.1"), tcp: []uint16{80, 443}},
		{addr: ip("192.0.2.2"), tcp: []uint16{80, 443}, udp: []uint16{53}},
		{addr: ip("192.0.2.3"), tcp: []uint16{80, 443}},
		{addr: ip("192.0.2.4"), tcp: []uint16{80, 443}},
		{addr: ip("2001:db8::1"), tcp: []uint16{80, 443}},
	}
	opt := options{batch: 2, privileged: true, full: true, extra: "-T4"}
	var got []string
	for _, j := range plan(hosts, opt, "/x") {
		got = append(got, strings.Join(j.args, " "))
	}
	want := []string{
		"-n -Pn -sV --open -sS -A --version-all -T4 -p T:80,443 192.0.2.1 192.0.2.3",
		"-n -Pn -sV --open -sS -sU -A --version-all -T4 -p T:80,443,U:53 192.0.2.2",
		"-n -Pn -sV --open -sS -A --version-all -T4 -p T:80,443 192.0.2.4",
		"-n -Pn -sV --open -sS -6 -A --version-all -T4 -p T:80,443 2001:db8::1",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
}

func TestPortRanges(t *testing.T) {
	all := make([]uint16, 65535)
	for i := range all {
		all[i] = uint16(i + 1)
	}
	for want, ports := range map[string][]uint16{
		"1-65535":        all,
		"22,80-81,65535": {22, 80, 81, 65535},
		"":               nil,
	} {
		if got := portRanges(ports); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestValidate(t *testing.T) {
	for extra, ok := range map[string]bool{"-T4 -Pn --script-args=a": true, "-oX x": false, "-p-": false, "-p 80": false, "-iL x": false} {
		if err := validate(options{report: "x", output: "o", threads: 1, batch: 1, extra: extra}); (err == nil) != ok {
			t.Errorf("%q: %v", extra, err)
		}
	}
}

func BenchmarkParseList(b *testing.B) {
	var buf bytes.Buffer
	for i := range 100000 {
		fmt.Fprintf(&buf, "open tcp %d 10.%d.%d.%d 1600000000\n", 80+i%4, i>>16&255, i>>8&255, i&252)
	}
	b.SetBytes(int64(buf.Len()))
	for b.Loop() {
		if _, err := parseReport(bytes.NewReader(buf.Bytes())); err != nil {
			b.Fatal(err)
		}
	}
}
