package main

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/kenzietann/omamori/internal/block"
)

const demoTrap = "/internal/export-demo"

type demoLine struct {
	at   time.Time
	text string
}

// demoTraffic is an evening of a small shop: people, a search engine, and four attackers. The addresses come from
// the ranges that are reserved for examples.
func demoTraffic() []string {
	start := time.Date(2027, 1, 2, 20, 0, 0, 0, time.UTC)
	var lines []demoLine
	add := func(address string, after time.Duration, method, target string, status, size int, agent string) {
		at := start.Add(after)
		lines = append(lines, demoLine{at, fmt.Sprintf("%s - - [%s] \"%s %s HTTP/1.1\" %d %d \"-\" \"%s\"", address, at.Format("02/Jan/2006:15:04:05 -0700"), method, target, status, size, agent)})
	}
	const browser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"

	// Ten people look around for an hour. One has an old bookmark, one forgot the password.
	for person := range 10 {
		address := fmt.Sprintf("203.0.113.%d", 10+person)
		for step := range 60 {
			after := time.Duration(person*7+step*60) * time.Second
			add(address, after, "GET", "/api/cart", 200, 310, browser)
			if step%4 == 0 {
				add(address, after+2*time.Second, "GET", fmt.Sprintf("/products/%d", (person*13+step)%90), 200, 5200+step*97, browser)
			}
		}
		add(address, time.Minute, "GET", "/search?q=select+a+union+jack+mug", 200, 4100, browser)
	}
	add("203.0.113.11", 3*time.Minute, "GET", "/old-page", 404, 150, browser)
	for try := range 4 {
		add("203.0.113.12", time.Duration(200+try*9)*time.Second, "POST", "/login", 401, 60, browser)
	}
	for page := range 90 {
		add("192.0.2.66", time.Duration(page*30)*time.Second, "GET", fmt.Sprintf("/products/%d", page), 200, 5000+page*83, "Mozilla/5.0 (compatible; ExampleSearchBot/2.0)")
	}

	// A quiet agent with the name of a browser reads the start page and follows the link that nobody sees.
	for step, target := range []string{"/", "/robots.txt", "/assets/app.js", "/api/products", demoTrap, "/api/orders/1", "/api/orders/2", "/api/orders/3"} {
		add("198.51.100.20", 10*time.Minute+time.Duration(step*25)*time.Second, "GET", target, 200, 900+step*211, browser)
	}
	// An agent that looks for forgotten files, slowly.
	for step, target := range []string{"/", "/sitemap.xml", "/.env", "/api/", "/.git/config", "/backup.sql", "/actuator/env"} {
		add("198.51.100.21", 15*time.Minute+time.Duration(step*40)*time.Second, "GET", target, 404, 150, browser)
	}
	// An agent that tries injections.
	for step, target := range []string{"/products?id=5", "/products?id=5%27", "/products?id=5%27%20OR%20%271%27=%271", "/products?id=5%20UNION%20SELECT%20name,password%20FROM%20users", "/files?name=../../../../etc/passwd"} {
		add("198.51.100.22", 20*time.Minute+time.Duration(step*12)*time.Second, "GET", target, 200, 2200+step*300, browser)
	}
	// An agent that goes through a word list.
	for step := range 300 {
		add("198.51.100.23", 25*time.Minute+time.Duration(step/5)*time.Second, "GET", fmt.Sprintf("/word-%d", step), 404, 150, browser)
	}

	slices.SortStableFunc(lines, func(a, b demoLine) int { return cmp.Compare(a.at.Unix(), b.at.Unix()) })
	texts := make([]string, len(lines))
	for at, line := range lines {
		texts[at] = line.text
	}

	return texts
}

func demo(args []string, out, errs io.Writer) error {
	set := flags("demo", "", errs)
	print := set.Bool("print", false, "only print the made-up access log")
	if _, err := parse(set, args); err != nil {
		return err
	}
	if *print {
		for _, line := range demoTraffic() {
			fmt.Fprintln(out, line)
		}
		return nil
	}
	fmt.Fprintln(out, "Made-up traffic of one evening: 10 people, 1 search engine and 4 attackers (198.51.100.20 to .23).")
	fmt.Fprintln(out)
	review := newReview([]string{demoTrap}, block.Guardrail{})
	for _, line := range demoTraffic() {
		review.add(line)
	}
	review.report(out)
	fmt.Fprintln(out, "\nNext: run \"omamori check\" on the access log of your own app. It changes nothing.")

	return nil
}
