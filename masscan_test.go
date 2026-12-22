package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"testing/iotest"
)

func TestParseReport(t *testing.T) {
	const xmlHead = `<?xml version="1.0"?><!-- masscan v1.0 scan --><nmaprun scanner="masscan">`
	xmlHost := func(proto, port, state string) string {
		return `<host endtime="1"><address addr="192.0.2.1" addrtype="ipv4"/><ports><port protocol="` + proto + `" portid="` + port + `"><state state="` + state + `" reason="syn-ack" reason_ttl="54"/></port></ports></host>`
	}
	for _, tt := range []struct {
		name, in, want string
		err            error
	}{
		{"list", "#masscan\nopen tcp 443 192.0.2.10 1\nopen tcp 80 192.0.2.2 1\nopen tcp 80 192.0.2.10 1\nopen tcp 80 192.0.2.10 2\nopen udp 53 192.0.2.10 1\nbanner tcp 80 192.0.2.10 1 http x\nopen icmp 0 192.0.2.9 1\n# end\n",
			"192.0.2.2:80\n192.0.2.10:80,443,U:53\n", nil},
		{"stdout", "Discovered open port 80/tcp on 192.0.2.1      \n", "192.0.2.1:80\n", nil},
		{"grepable", "# Masscan 1.3.2 scan initiated x\nTimestamp: 1\tHost: 192.0.2.1 ()\tPorts: 443/open/tcp//https//\n", "192.0.2.1:443\n", nil},
		{"json", "[\n{   \"ip\": \"192.0.2.1\",   \"timestamp\": \"1\", \"ports\": [ {\"port\": 80, \"proto\": \"tcp\", \"status\": \"open\"} ] }\n,\n{finished: 1}\n]\n", "192.0.2.1:80\n", nil},
		{"ndjson", `{"ip":"192.0.2.1","timestamp":"1","port":53,"proto":"udp","rec_type":"status","data":{"status":"open"}}`, "192.0.2.1:U:53\n", nil},
		{"xml", xmlHead + xmlHost("tcp", "80", "open") + xmlHost("tcp", "81", "closed") + "</nmaprun>", "192.0.2.1:80\n", nil},
		{"truncated xml", xmlHead + xmlHost("tcp", "80", "open") + `<host endt`, "192.0.2.1:80\n", errPartial},
		{"ipv6 list", "open tcp 80 2001:db8::1 1\n", "[2001:db8::1]:80\n", nil},
		{"ip:port list", "192.0.2.1:443\n192.0.2.1:80,U:53\n[2001:db8::1]:22\n", "192.0.2.1:80,443,U:53\n[2001:db8::1]:22\n", nil},
		{"ipv6 first", "[2001:db8::1]:22\n", "[2001:db8::1]:22\n", nil},
		{"empty", "\n", "", nil},
		{"no results", "#masscan\n# end\n", "", nil},
		{"foreign text", "hello\n", "", errFormat},
		{"foreign xml", "<a></a>", "", errFormat},
		{"foreign json", `{"a":1}`, "", errFormat},
	} {
		t.Run(tt.name, func(t *testing.T) {
			hosts, err := parseReport(iotest.OneByteReader(strings.NewReader(tt.in)))
			if !errors.Is(err, tt.err) {
				t.Errorf("error = %v, want %v", err, tt.err)
			}
			var got bytes.Buffer
			if err := writeList(&got, hosts); err != nil {
				t.Fatal(err)
			}
			if got.String() != tt.want {
				t.Errorf("got %q, want %q", &got, tt.want)
			}
		})
	}
}

func FuzzParseReport(f *testing.F) {
	f.Add("open tcp 80 192.0.2.1 1\n192.0.2.1:80,U:53")
	f.Add(`[{"ip":"192.0.2.1","ports":[{"port":80,"proto":"tcp"}]}]`)
	f.Add(`<nmaprun><host><address addr="192.0.2.1"/><port protocol="tcp" portid="1"><state state="open"/></port></host></nmaprun>`)
	f.Fuzz(func(t *testing.T, in string) {
		hosts, _ := parseReport(strings.NewReader(in))
		// The list must survive a round trip.
		var first, second bytes.Buffer
		writeList(&first, hosts)
		again, err := parseReport(bytes.NewReader(first.Bytes()))
		if err != nil {
			t.Fatalf("%v reading %q", err, &first)
		}
		writeList(&second, again)
		if first.String() != second.String() {
			t.Fatalf("%q became %q", &first, &second)
		}
	})
}
