package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// block locates one host inside a partial report. Only offsets are kept in
// memory, so large scans merge with little of it.
type block struct {
	addr     netip.Addr
	file     string
	off, len int
}

type mergeStats struct{ hosts, open, timedOut int }

// mergeReports joins the partial reports of every job, ordered by address.
// Host data is copied byte by byte from nmap's own output.
func mergeReports(jobs []job, output string, partial, withJSON bool) (mergeStats, error) {
	var stats mergeStats
	var xmlBlocks, textBlocks, grepBlocks []block
	var head runHead
	for _, j := range jobs {
		for _, part := range []struct {
			ext    string
			blocks *[]block
			split  func([]byte) []block
		}{
			{extXML, &xmlBlocks, splitXML},
			{extText, &textBlocks, splitText},
			{extGrep, &grepBlocks, splitGrep},
		} {
			data, err := os.ReadFile(j.base + part.ext)
			if err != nil {
				return stats, err
			}
			for _, b := range part.split(data) {
				b.file = j.base + part.ext
				*part.blocks = append(*part.blocks, b)
			}
			if part.ext == extXML {
				head.add(data)
			}
		}
	}

	command := strings.Join(os.Args, " ")
	started := time.Unix(head.start, 0).Format(time.ANSIC)
	finished := time.Unix(head.end, 0).Format(time.ANSIC)
	summary := fmt.Sprintf("Nmap done at %s; %d IP addresses (%d hosts up) scanned in %d.00 seconds", finished, head.total, head.up, head.end-head.start)
	textHead := fmt.Sprintf("# Nmap %s scan initiated %s as: %s\n", head.version, started, command)
	textTail := "# " + strings.Replace(summary, ";", " --", 1) + "\n"

	err := writeAtomic(output+".nmap.xml", func(w io.Writer) error {
		exit := `exit="success"`
		if partial {
			exit = `exit="error" errormsg="some nmap runs failed"`
		}
		return writeBlocks(w, xmlBlocks,
			fmt.Sprintf("%s<nmaprun scanner=\"nmap\" args=\"%s\" start=\"%d\" startstr=\"%s\" version=\"%s\" xmloutputversion=\"%s\">\n%s<verbose level=\"0\"/>\n<debugging level=\"0\"/>\n",
				head.prolog, escape(command), head.start, started, head.version, head.format, scanInfo(jobs)),
			fmt.Sprintf("<runstats><finished time=\"%d\" timestr=\"%s\" summary=\"%s\" elapsed=\"%d.00\" %s/><hosts up=\"%d\" down=\"%d\" total=\"%d\"/>\n</runstats>\n</nmaprun>\n",
				head.end, finished, escape(summary), head.end-head.start, exit, head.up, head.total-head.up, head.total))
	})
	if err != nil {
		return stats, err
	}
	if err := writeAtomic(output+".nmap.txt", func(w io.Writer) error {
		return writeBlocks(w, textBlocks, textHead, textTail)
	}); err != nil {
		return stats, err
	}
	if err := writeAtomic(output+".nmap.grepable", func(w io.Writer) error {
		return writeBlocks(w, grepBlocks, textHead, textTail)
	}); err != nil {
		return stats, err
	}
	err = writeAtomic(output+".fprint", func(w io.Writer) error {
		stats, err = writeFingerprints(w, xmlBlocks)
		return err
	})
	if err == nil && withJSON {
		err = writeAtomic(output+".jsonl", func(w io.Writer) error { return writeJSON(w, xmlBlocks) })
	}
	return stats, err
}

func escape(s string) string {
	var b strings.Builder
	xml.EscapeText(&b, []byte(s)) // a strings.Builder never fails
	return b.String()
}

// readBlocks calls fn with the bytes of each block, in address order.
func readBlocks(blocks []block, fn func(block, []byte) error) error {
	slices.SortStableFunc(blocks, func(a, b block) int { return a.addr.Compare(b.addr) })
	var f *os.File
	defer func() {
		if f != nil {
			f.Close()
		}
	}()
	var buf []byte
	for _, b := range blocks {
		if f == nil || f.Name() != b.file {
			if f != nil {
				f.Close()
			}
			var err error
			if f, err = os.Open(b.file); err != nil {
				return err
			}
		}
		buf = slices.Grow(buf[:0], b.len)[:b.len]
		if _, err := f.ReadAt(buf, int64(b.off)); err != nil {
			return err
		}
		if err := fn(b, buf); err != nil {
			return err
		}
	}
	return nil
}

func writeBlocks(w io.Writer, blocks []block, head, tail string) error {
	bw := bufio.NewWriterSize(w, 256<<10)
	bw.WriteString(head)
	if err := readBlocks(blocks, func(_ block, data []byte) error {
		bw.Write(bytes.TrimRight(data, "\n"))
		return bw.WriteByte('\n') // bufio keeps the first error
	}); err != nil {
		return err
	}
	bw.WriteString(tail)
	return bw.Flush()
}

// ---- XML ----

// runHead accumulates the run-level data of the partial reports.
type runHead struct {
	prolog, version, format string
	start, end              int64
	up, total               int
}

var (
	reRun      = regexp.MustCompile(`<nmaprun [^>]*?start="(\d+)"[^>]*? version="([^"]*)"[^>]*?xmloutputversion="([^"]*)"`)
	reFinished = regexp.MustCompile(`<finished time="(\d+)"`)
	reHosts    = regexp.MustCompile(`<hosts up="(\d+)" down="\d+" total="(\d+)"`)
	reAddress  = regexp.MustCompile(`<address addr="([^"]+)" addrtype="ipv[46]"`)
)

func (h *runHead) add(data []byte) {
	if m := reRun.FindSubmatch(data); m != nil {
		start, _ := strconv.ParseInt(string(m[1]), 10, 64)
		if h.start == 0 || start < h.start {
			h.start = start
		}
		if h.version == "" {
			h.version, h.format = string(m[2]), string(m[3])
			prolog, _, _ := bytes.Cut(data, []byte("<nmaprun"))
			prolog, _, _ = bytes.Cut(prolog, []byte("<!-- "))
			h.prolog = string(prolog)
		}
	}
	tail := data[max(0, len(data)-1024):]
	if m := reFinished.FindSubmatch(tail); m != nil {
		end, _ := strconv.ParseInt(string(m[1]), 10, 64)
		h.end = max(h.end, end)
	}
	if m := reHosts.FindSubmatch(tail); m != nil {
		up, _ := strconv.Atoi(string(m[1]))
		total, _ := strconv.Atoi(string(m[2]))
		h.up += up
		h.total += total
	}
}

// scanInfo describes the union of the ports scanned by all jobs.
func scanInfo(jobs []job) string {
	var tcp, udp []uint16
	for _, j := range jobs {
		tcp = append(tcp, j.hosts[0].tcp...)
		udp = append(udp, j.hosts[0].udp...)
	}
	scanType := "connect"
	if slices.Contains(jobs[0].args, "-sS") || slices.Contains(jobs[0].args, "-sU") {
		scanType = "syn"
	}
	var b strings.Builder
	for _, p := range []struct {
		kind, proto string
		ports       []uint16
	}{{scanType, "tcp", tcp}, {"udp", "udp", udp}} {
		slices.Sort(p.ports)
		ports := slices.Compact(p.ports)
		if len(ports) > 0 {
			fmt.Fprintf(&b, "<scaninfo type=\"%s\" protocol=\"%s\" numservices=\"%d\" services=\"%s\"/>\n", p.kind, p.proto, len(ports), portRanges(ports))
		}
	}
	return b.String()
}

// splitXML finds each <host>...</host>. nmap escapes "<" in every value, so
// the search cannot match inside data.
func splitXML(data []byte) []block {
	var blocks []block
	pos := max(0, bytes.Index(data, []byte("<nmaprun")))
	for {
		start := bytes.Index(data[pos:], []byte("<host "))
		if start < 0 {
			return blocks
		}
		start += pos
		size := bytes.Index(data[start:], []byte("</host>"))
		if size < 0 {
			return blocks
		}
		size += len("</host>")
		pos = start + size
		if m := reAddress.FindSubmatch(data[start:pos]); m != nil {
			if addr, err := netip.ParseAddr(string(m[1])); err == nil {
				blocks = append(blocks, block{addr: addr, off: start, len: size})
			}
		}
	}
}

// ---- Text and grepable ----

// Run-level lines nmap prints after the last host.
var textFooters = []string{"# Nmap done", "Service detection performed", "OS and Service detection performed", "OS detection performed", "Post-scan script results", "Read data files from"}

func splitText(data []byte) []block {
	return splitLines(data, func(line string) (netip.Addr, lineKind) {
		if rest, ok := strings.CutPrefix(line, "Nmap scan report for "); ok {
			// "1.2.3.4" or "name (1.2.3.4)"
			if i := strings.LastIndexByte(rest, '('); i >= 0 {
				rest, _, _ = strings.Cut(rest[i+1:], ")")
			}
			addr, err := netip.ParseAddr(rest)
			if err != nil {
				return addr, lineOther
			}
			return addr, lineHost
		}
		for _, footer := range textFooters {
			if strings.HasPrefix(line, footer) {
				return netip.Addr{}, lineOther
			}
		}
		return netip.Addr{}, lineContinue
	})
}

func splitGrep(data []byte) []block {
	return splitLines(data, func(line string) (netip.Addr, lineKind) {
		if rest, ok := strings.CutPrefix(line, "Host: "); ok {
			ip, _, _ := strings.Cut(rest, " ")
			if addr, err := netip.ParseAddr(ip); err == nil {
				return addr, lineHost
			}
		}
		return netip.Addr{}, lineOther
	})
}

type lineKind int

const (
	lineOther    lineKind = iota // belongs to no host
	lineHost                     // starts a host
	lineContinue                 // belongs to the current host, if any
)

func splitLines(data []byte, classify func(string) (netip.Addr, lineKind)) []block {
	var blocks []block
	inHost := false
	for off := 0; off < len(data); {
		size := bytes.IndexByte(data[off:], '\n') + 1
		if size == 0 {
			size = len(data) - off
		}
		addr, kind := classify(strings.TrimRight(string(data[off:off+size]), "\r\n"))
		switch {
		case kind == lineHost:
			blocks = append(blocks, block{addr: addr, off: off, len: size})
			inHost = true
		case kind == lineContinue && inHost:
			blocks[len(blocks)-1].len += size
		default:
			inHost = false
		}
		off += size
	}
	return blocks
}

// ---- Fingerprints ----

type xmlHost struct {
	TimedOut bool `xml:"timedout,attr"`
	Ports    []struct {
		Protocol string `xml:"protocol,attr"`
		ID       string `xml:"portid,attr"`
		State    struct {
			State string `xml:"state,attr"`
		} `xml:"state"`
		Service struct {
			Name    string `xml:"name,attr"`
			Product string `xml:"product,attr"`
			Version string `xml:"version,attr"`
			Tunnel  string `xml:"tunnel,attr"`
		} `xml:"service"`
		Scripts []struct {
			ID     string `xml:"id,attr"`
			Output string `xml:"output,attr"`
		} `xml:"script"`
	} `xml:"ports>port"`
}

// writeFingerprints writes "ip:port:service:product:version" for each open
// TCP port and counts what the report contains.
func writeFingerprints(w io.Writer, blocks []block) (mergeStats, error) {
	var stats mergeStats
	bw := bufio.NewWriter(w)
	err := readBlocks(blocks, func(b block, data []byte) error {
		var h xmlHost
		if err := xml.Unmarshal(data, &h); err != nil {
			return fmt.Errorf("%s: %w", b.addr, err)
		}
		stats.hosts++
		if h.TimedOut {
			stats.timedOut++
		}
		ip := b.addr.String()
		if b.addr.Is6() {
			ip = "[" + ip + "]"
		}
		for _, p := range h.Ports {
			if p.State.State != "open" {
				continue
			}
			stats.open++
			if p.Protocol == "tcp" {
				fmt.Fprintf(bw, "%s:%s:%s:%s:%s\n", ip, p.ID, p.Service.Name, strings.TrimRight(p.Service.Product, ":"), strings.TrimRight(p.Service.Version, ":"))
			}
		}
		return nil
	})
	return stats, errors.Join(err, bw.Flush())
}

type jsonService struct {
	IP       string            `json:"ip"`
	Port     int               `json:"port"`
	Protocol string            `json:"protocol"`
	State    string            `json:"state"`
	Service  string            `json:"service,omitempty"`
	TLS      bool              `json:"tls"`
	Product  string            `json:"product,omitempty"`
	Version  string            `json:"version,omitempty"`
	Scripts  map[string]string `json:"scripts,omitempty"`
}

// writeJSON writes one object per port.
func writeJSON(w io.Writer, blocks []block) error {
	bw := bufio.NewWriter(w)
	enc := json.NewEncoder(bw)
	enc.SetEscapeHTML(false)
	err := readBlocks(blocks, func(b block, data []byte) error {
		var h xmlHost
		if err := xml.Unmarshal(data, &h); err != nil {
			return fmt.Errorf("%s: %w", b.addr, err)
		}
		for _, p := range h.Ports {
			port, err := strconv.Atoi(p.ID)
			if err != nil {
				return err
			}
			s := jsonService{
				IP: b.addr.String(), Port: port, Protocol: p.Protocol, State: p.State.State,
				Service: p.Service.Name, TLS: p.Service.Tunnel == "ssl",
				Product: p.Service.Product, Version: p.Service.Version,
			}
			for _, script := range p.Scripts {
				if s.Scripts == nil {
					s.Scripts = map[string]string{}
				}
				s.Scripts[script.ID] = script.Output
			}
			if err := enc.Encode(s); err != nil {
				return err
			}
		}
		return nil
	})
	return errors.Join(err, bw.Flush())
}
