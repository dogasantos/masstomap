<p align="center">
  <img src="assets/banner.svg" alt="masstomap: masscan finds the ports, nmap tells you what runs on them" width="100%">
</p>

<p align="center">
  <a href="https://github.com/dogasantos/masstomap/tags"><img src="https://img.shields.io/github/v/tag/dogasantos/masstomap?label=version&color=c084fc" alt="Version"></a>
  <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/dogasantos/masstomap?color=00ADD8&logo=go&logoColor=white" alt="Go version"></a>
  <img src="https://img.shields.io/badge/requires-nmap-fbbf24" alt="Requires nmap">
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#options">Options</a> ·
  <a href="#output-files">Output</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#stop-and-resume">Resume</a>
</p>

---

**masstomap** takes the open ports found by masscan and runs nmap service detection and scripts on exactly those ports. You get the speed of masscan for discovery and the detail of nmap for identification, merged into one report.

It takes care of what a shell loop gets wrong on large scans: grouping hosts, running nmap in parallel, resuming after an interruption, retrying failures and producing a single valid nmap XML.

## Highlights

| | |
|---|---|
| ⚡ **Grouped scans** | Hosts with the same open ports share one nmap process. In a local test with 32 hosts, grouping took 8 s and one process per host took 50 s |
| ⏯️ **Resumable** | Stop at any time and run the same command to continue |
| 🧩 **One valid report** | Merged XML, text and grepable reports, sorted by IP. The XML follows nmap's own DTD |
| 📥 **Many inputs** | Every masscan text format, plus plain `ip:port` lists |
| 🌐 **TCP, UDP and IPv6** | Each port is scanned with its own protocol |
| 🛟 **Honest failures** | Failed runs are retried, reported and reflected in the exit code |

## Install

You need [nmap](https://nmap.org/download) in your `PATH` and [Go](https://go.dev/dl/) 1.24 or newer.

```sh
go install github.com/dogasantos/masstomap@latest
```

Check it:

```sh
masstomap -version
```

<details>
<summary><b><code>masstomap: command not found</code></b></summary>

<br>

Go installs binaries in `$(go env GOPATH)/bin`. Add that directory to your `PATH`:

```sh
export PATH="$PATH:$(go env GOPATH)/bin"
```

`sudo` uses its own `PATH`. To run as root, copy the binary to a system directory:

```sh
sudo install -m 755 "$(go env GOPATH)/bin/masstomap" /usr/local/bin/masstomap
```

</details>

<details>
<summary><b>Build from source</b></summary>

<br>

```sh
git clone https://github.com/dogasantos/masstomap.git
cd masstomap
go build -trimpath -ldflags="-s -w" -o masstomap .
sudo install -m 755 masstomap /usr/local/bin/masstomap
```

</details>

<details>
<summary><b>Coming from the Python version</b></summary>

<br>

| Python | Go |
|---|---|
| `-m`, `-o`, `-sl`, `-t`, `-n`, `-v` | unchanged |
| `-r`, `--resume` | automatic. `-r` now sets `--min-rate` |
| `--group-ports` | automatic, tuned with `-b` |
| `--max-retries` | `-retries` |
| `--timeout` | `-host-timeout`, for example `5m` |
| `--json` | `-json`, now with the services found |
| `--log-file` | redirect stderr: `2> scan.log` |
| `--rate-limit` | removed, use `-t` and `-r` |
| `-A --version-all` always on | opt in with `-full` |

</details>

## Quick start

```sh
sudo masscan 192.0.2.0/24 -p1-65535 --rate 1000 -oL ports.txt
sudo masstomap -m ports.txt -o scan
```

**Deeper scan**, with OS detection, default scripts and every version probe:

```sh
sudo masstomap -m ports.txt -o scan -full
```

**Only convert** the report to `ip:port1,port2`:

```sh
masstomap -m ports.txt -n
```

**Web targets**, with [webmapper](https://github.com/dogasantos/webmapper):

```sh
webmapper -n scan.nmap.xml -o urls.txt
```

> [!NOTE]
> As root, masstomap uses a SYN scan. Without root it uses a TCP connect scan, and UDP ports are ignored with a warning because nmap cannot scan them.

> [!WARNING]
> Scan only hosts you are authorized to test.

## Options

| Flag | Description | Default |
|---|---|---|
| `-m`, `-masscan` | masscan report, `-` for stdin | required |
| `-o`, `-nmap-output` | base name of the output files | `scanreport` |
| `-n`, `-noscan` | only write the `ip:ports` list | off |
| `-sl`, `-script-list` | NSE scripts, comma-separated. `""` disables them | see below |
| `-full` | add `-A --version-all` | off |
| `-json` | also write services as JSON lines | off |
| `-t`, `-threads` | nmap processes at the same time | `8` |
| `-b` | maximum hosts per nmap process | `16` |
| `-r` | nmap `--min-rate`, `0` disables it | `200` |
| `-retries` | extra attempts for a failed nmap run | `1` |
| `-host-timeout` | give up on a host after this long | none |
| `-max-ports` | skip hosts with more open ports than this | none |
| `-nmap-args` | extra nmap arguments, separated by spaces | none |
| `-fresh` | ignore the results of an interrupted run | off |
| `-v`, `-verbose` | print every nmap command | off |
| `-version` | print the version | |

Default scripts: `http-title`, `http-server-header`, `http-open-proxy`, `http-methods`, `http-headers` and `ssl-cert`.

> [!TIP]
> Some firewalls answer on every port, and masscan reports thousands of open ports for them. `-max-ports 500` keeps those hosts from taking over the scan.

| Exit code | Meaning |
|:---:|---|
| `0` | Every host was scanned |
| `1` | Error, interruption, or some nmap runs failed. In the last case the partial report is still written |
| `2` | Invalid usage |

## Input formats

The format is detected automatically.

| Source | Formats |
|---|---|
| masscan | list (`-oL`), JSON (`-oJ`), NDJSON (`-oD`), XML (`-oX`), grepable (`-oG`), plain stdout |
| Other tools | one `ip:port` or `ip:port1,port2` per line, `[ipv6]:port` for IPv6, `U:` before UDP ports |

Convert masscan's binary format (`-oB`) first: `masscan --readscan scan.bin -oL ports.txt`.

## Output files

With `-m ports.txt -o scan`:

| File | Content |
|---|---|
| `ports.txt.new` | `ip:port1,port2` list, for your own nmap runs |
| `scan.nmap.xml` | nmap XML |
| `scan.nmap.txt` | nmap normal output |
| `scan.nmap.grepable` | nmap grepable output |
| `scan.fprint` | `ip:port:service:product:version` for each open TCP port |
| `scan.jsonl` | one JSON object per port, with `-json` |

Existing files with these names are replaced once the new scan is complete.

## How it works

```mermaid
flowchart LR
    M[masscan report] --> P[Parse and remove duplicates]
    P --> G[Group hosts by open ports]
    G --> N1[nmap]
    G --> N2[nmap]
    G --> N3[nmap]
    N1 --> J[Merge and sort by IP]
    N2 --> J
    N3 --> J
    J --> O[XML, text, grepable, fprint, JSON]
```

Each nmap run uses `-n -Pn -sV --open`, with `-sS` or `-sT` for TCP and `-sU` for UDP. `-Pn` matters: masscan already proved the host is up, and many hosts ignore nmap's own discovery. `-n` skips reverse DNS.

## Stop and resume

Partial results live in `<output>.parts/` while the scan runs. Press `Ctrl+C` to stop, then run the same command to continue from where it was. nmap runs that were in progress start over.

> [!IMPORTANT]
> Leave `-fresh` out when resuming. It discards the partial results and scans everything again.

Changing the report or any scan option starts new runs for the affected hosts. The directory is removed after a complete scan, unless it holds results from other options.

## Development

```sh
go test -race ./...
go test -run xxx -fuzz FuzzParseReport -fuzztime 30s
```
