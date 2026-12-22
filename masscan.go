package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
)

// host is a target with its open ports, sorted and without duplicates.
type host struct {
	addr     netip.Addr
	tcp, udp []uint16
}

var (
	errPartial = errors.New("report is truncated or damaged")
	errFormat  = errors.New("unrecognized format, expected a masscan report or an ip:port list")
)

const maxToken = 64 << 20

// collector gathers ports by address.
type collector map[netip.Addr]*host

func (c collector) add(ip, proto, port string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return false
	}
	if proto != "tcp" && proto != "udp" {
		return true // valid record of a protocol nmap is not asked to scan
	}
	addr = addr.Unmap()
	h := c[addr]
	if h == nil {
		h = &host{addr: addr}
		c[addr] = h
	}
	if proto == "tcp" {
		h.tcp = append(h.tcp, uint16(n))
	} else {
		h.udp = append(h.udp, uint16(n))
	}
	return true
}

func (c collector) hosts() []host {
	hosts := make([]host, 0, len(c))
	for _, h := range c {
		slices.Sort(h.tcp)
		slices.Sort(h.udp)
		h.tcp, h.udp = slices.Compact(h.tcp), slices.Compact(h.udp)
		hosts = append(hosts, *h)
	}
	slices.SortFunc(hosts, func(a, b host) int { return a.addr.Compare(b.addr) })
	return hosts
}

func readReport(path string) ([]host, error) {
	in := io.Reader(os.Stdin)
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		in = f
	}
	hosts, err := parseReport(in)
	if errors.Is(err, errPartial) && len(hosts) > 0 {
		log.Printf("warning: %v, continuing with the %d hosts that could be read", err, len(hosts))
		return hosts, nil
	}
	return hosts, err
}

// parseReport detects the format from the first byte. An empty report is
// valid: masscan writes one when it finds nothing.
func parseReport(r io.Reader) ([]host, error) {
	br := bufio.NewReaderSize(r, 256<<10)
	c := collector{}
	for {
		b, err := br.ReadByte()
		if err == io.EOF {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			continue
		}
		if err := br.UnreadByte(); err != nil {
			return nil, err
		}
		isIPv6 := false
		if b == '[' {
			next, _ := br.Peek(6)
			isIPv6 = bytes.ContainsRune(next, ':') && !bytes.ContainsRune(next, '{')
		}
		switch {
		case b == '<':
			err = c.parseXML(br)
		case b == '{' || b == '[' && !isIPv6:
			err = c.parseJSON(br)
		default:
			err = c.parseText(br)
		}
		return c.hosts(), err
	}
}

// parseXML reads masscan -oX, which has one <host> per open port.
func (c collector) parseXML(r io.Reader) error {
	dec := xml.NewDecoder(r)
	root := false
	for {
		tok, err := dec.RawToken()
		if err == io.EOF {
			if !root {
				return errFormat
			}
			return errPartial // the root end tag returns first
		}
		if err != nil {
			if !root {
				return errFormat
			}
			return errPartial
		}
		if end, ok := tok.(xml.EndElement); ok && end.Name.Local == "nmaprun" {
			return nil
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch start.Name.Local {
		case "nmaprun":
			root = true
		case "host":
			if err := c.parseHost(dec); err != nil {
				return errPartial
			}
		}
	}
}

func (c collector) parseHost(dec *xml.Decoder) error {
	var ip, proto, port string
	for {
		tok, err := dec.RawToken()
		if err != nil {
			return err
		}
		switch tok := tok.(type) {
		case xml.StartElement:
			switch tok.Name.Local {
			case "address":
				if xmlAttr(tok, "addrtype") != "mac" {
					ip = xmlAttr(tok, "addr")
				}
			case "port":
				proto, port = xmlAttr(tok, "protocol"), xmlAttr(tok, "portid")
			case "state":
				if xmlAttr(tok, "state") == "open" {
					c.add(ip, proto, port)
				}
			}
		case xml.EndElement:
			if tok.Name.Local == "host" {
				return nil
			}
		}
	}
}

func xmlAttr(e xml.StartElement, name string) string {
	for _, a := range e.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

type jsonPort struct {
	Port   uint16 `json:"port"`
	Proto  string `json:"proto"`
	Status string `json:"status"`
}

type jsonRecord struct {
	IP       string     `json:"ip"`
	Ports    []jsonPort `json:"ports"` // -oJ
	jsonPort            // -oD
	Data     struct {
		Status string `json:"status"`
	} `json:"data"`
}

// parseJSON decodes record by record. masscan leaves trailing commas and an
// unquoted {finished: 1} marker, which a whole-document decoder rejects.
func (c collector) parseJSON(r io.Reader) error {
	sc := newScanner(r)
	sc.Split(splitObjects)
	good, bad := 0, 0
	for sc.Scan() {
		if bytes.HasPrefix(sc.Bytes(), []byte("{finished")) {
			continue
		}
		var rec jsonRecord
		if json.Unmarshal(sc.Bytes(), &rec) != nil {
			bad++
			continue
		}
		if _, err := netip.ParseAddr(rec.IP); err != nil {
			bad++
			continue
		}
		good++
		ports := rec.Ports
		if rec.Port != 0 {
			ports = append(ports, jsonPort{rec.Port, rec.Proto, rec.Data.Status})
		}
		for _, p := range ports {
			// Banner records carry no status: the port answered, so it is open.
			if p.Status == "" || p.Status == "open" {
				c.add(rec.IP, p.Proto, strconv.Itoa(int(p.Port)))
			}
		}
	}
	switch err := sc.Err(); {
	case err != nil && !errors.Is(err, io.ErrUnexpectedEOF):
		return err
	case good == 0 && bad > 0:
		return errFormat
	case bad > 0:
		return fmt.Errorf("%d malformed records: %w", bad, errPartial)
	case err != nil:
		return errPartial
	}
	return nil
}

// splitObjects is a bufio.SplitFunc that yields each top-level {...}.
func splitObjects(data []byte, atEOF bool) (int, []byte, error) {
	start := bytes.IndexByte(data, '{')
	if start < 0 {
		return len(data), nil, nil
	}
	depth, quoted := 0, false
	for i := start; i < len(data); i++ {
		c := data[i]
		switch {
		case quoted && c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '{':
			depth++
		case c == '}':
			if depth--; depth == 0 {
				return i + 1, data[start : i+1], nil
			}
		}
	}
	if atEOF {
		return 0, nil, io.ErrUnexpectedEOF
	}
	return start, nil, nil
}

func newScanner(r io.Reader) *bufio.Scanner {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), maxToken)
	return sc
}

// parseText reads masscan -oL, -oG and stdout, plus ip:port lists.
func (c collector) parseText(r io.Reader) error {
	sc := newScanner(r)
	recognized := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		ok := false
		switch {
		case line == "":
		case line[0] == '#':
			ok = strings.HasPrefix(strings.ToLower(strings.TrimLeft(line, "# ")), "masscan")
		case strings.HasPrefix(line, "Starting masscan "):
			ok = true
		case strings.HasPrefix(line, "open "), strings.HasPrefix(line, "banner "):
			// "open tcp 80 1.2.3.4 1600000000"
			if f := strings.Fields(line); len(f) >= 4 {
				ok = c.add(f[3], f[1], f[2])
			}
		case strings.HasPrefix(line, "Discovered open port "):
			// "Discovered open port 80/tcp on 1.2.3.4"
			if f := strings.Fields(line); len(f) >= 6 {
				port, proto, _ := strings.Cut(f[3], "/")
				ok = c.add(f[5], proto, port)
			}
		case strings.HasPrefix(line, "Host: "), strings.HasPrefix(line, "Timestamp: "):
			ok = c.grepable(line)
		default:
			ok = c.list(line)
		}
		recognized = recognized || ok
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if !recognized {
		return errFormat
	}
	return nil
}

// grepable reads "Timestamp: 1\tHost: 1.2.3.4 ()\tPorts: 80/open/tcp//http//".
func (c collector) grepable(line string) bool {
	ip, ok := "", false
	for section := range strings.SplitSeq(line, "\t") {
		if rest, found := strings.CutPrefix(section, "Host: "); found {
			ip, _, _ = strings.Cut(rest, " ")
		} else if rest, found := strings.CutPrefix(section, "Ports: "); found {
			for entry := range strings.SplitSeq(rest, ", ") {
				f := strings.SplitN(entry, "/", 4)
				if len(f) == 4 && f[1] == "open" && c.add(ip, f[2], f[0]) {
					ok = true
				}
			}
		}
	}
	return ok
}

// list reads "1.2.3.4:80,443,U:53" and "[2001:db8::1]:80", the format written
// by writeList and by most port scanners.
func (c collector) list(line string) bool {
	ip, ports, found := strings.Cut(line, ":")
	if strings.HasPrefix(line, "[") {
		ip, ports, found = strings.Cut(line[1:], "]:")
	}
	if !found {
		return false
	}
	ok := false
	for port := range strings.SplitSeq(ports, ",") {
		proto := "tcp"
		if rest, udp := strings.CutPrefix(port, "U:"); udp {
			proto, port = "udp", rest
		}
		ok = c.add(ip, proto, port) || ok
	}
	return ok
}

func writeList(w io.Writer, hosts []host) error {
	bw := bufio.NewWriter(w)
	for _, h := range hosts {
		var ports []string
		for _, p := range h.tcp {
			ports = append(ports, strconv.Itoa(int(p)))
		}
		for _, p := range h.udp {
			ports = append(ports, "U:"+strconv.Itoa(int(p)))
		}
		ip := h.addr.String()
		if h.addr.Is6() {
			ip = "[" + ip + "]"
		}
		fmt.Fprintf(bw, "%s:%s\n", ip, strings.Join(ports, ","))
	}
	return bw.Flush()
}

func limitPorts(hosts []host, limit int) (kept []host, skipped int) {
	if limit == 0 {
		return hosts, 0
	}
	for _, h := range hosts {
		if len(h.tcp)+len(h.udp) > limit {
			skipped++
			continue
		}
		kept = append(kept, h)
	}
	return kept, skipped
}

func dropUDP(hosts []host) (kept []host, dropped int) {
	for _, h := range hosts {
		if len(h.udp) > 0 {
			dropped++
			h.udp = nil
		}
		if len(h.tcp) > 0 {
			kept = append(kept, h)
		}
	}
	return kept, dropped
}
