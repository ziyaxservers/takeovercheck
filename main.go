// takeovercheck - detect dangling DNS records vulnerable to subdomain takeover.
//
// Reads hosts from the command line or stdin, resolves each one's CNAME, matches it
// against known service fingerprints, and reports which look claimable.
//
// Only check domains you own or are authorised to assess.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"takeovercheck/check"
	"takeovercheck/fingerprints"
)

func main() {
	var (
		workers     = flag.Int("workers", 20, "concurrent checks")
		httpTimeout = flag.Duration("http-timeout", 10*time.Second, "HTTP timeout")
		dnsTimeout  = flag.Duration("dns-timeout", 5*time.Second, "DNS timeout")
		jsonOut     = flag.Bool("json", false, "JSON output")
		listFP      = flag.Bool("list-fingerprints", false, "list known services and exit")
		onlyVuln    = flag.Bool("only-vulnerable", false, "print only vulnerable/potential hosts")
	)
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: takeovercheck [options] <host>... (or pipe hosts on stdin)")
		flag.PrintDefaults()
	}
	flag.Parse()

	if *listFP {
		for _, fp := range fingerprints.All {
			fmt.Printf("%-16s %s\n", fp.Service, strings.Join(fp.CNAMEs, ", "))
		}
		return
	}

	hosts := flag.Args()
	if len(hosts) == 0 {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			if line := strings.TrimSpace(sc.Text()); line != "" {
				hosts = append(hosts, line)
			}
		}
	}
	if len(hosts) == 0 {
		flag.Usage()
		os.Exit(2)
	}

	checker := check.New(*httpTimeout, *dnsTimeout)
	results := make([]check.Result, len(hosts))

	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < *workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				results[i] = checker.Check(hosts[i])
			}
		}()
	}
	for i := range hosts {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	vulnerable := 0
	var shown []check.Result
	for _, r := range results {
		if r.Status == check.StatusVulnerable || r.Status == check.StatusPotential {
			vulnerable++
		}
		if *onlyVuln && r.Status != check.StatusVulnerable && r.Status != check.StatusPotential {
			continue
		}
		shown = append(shown, r)
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(shown)
	} else {
		for _, r := range shown {
			mark := map[check.Status]string{
				check.StatusVulnerable: "!!", check.StatusPotential: "? ",
				check.StatusOK: "ok", check.StatusNoResolve: "--", check.StatusError: "er",
			}[r.Status]
			line := fmt.Sprintf("[%s] %-40s %s", mark, r.Host, r.Status)
			if r.CNAME != "" {
				line += " -> " + r.CNAME
			}
			fmt.Println(line)
			if r.Detail != "" {
				fmt.Printf("       %s\n", r.Detail)
			}
		}
	}
	fmt.Fprintf(os.Stderr, "[*] %d host(s), %d flagged\n", len(hosts), vulnerable)
	if vulnerable > 0 {
		os.Exit(1)
	}
}
