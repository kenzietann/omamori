package toolreview

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

func attribute(element xml.StartElement, name string) string {
	for _, a := range element.Attr {
		if a.Name.Space == "" && a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func (r *Report) nmap(ctx context.Context, data []byte) error {
	d := xml.NewDecoder(bytes.NewReader(data))
	var path []string
	var root, finished bool
	var hosts, ports, hostPorts, skippedTargets int
	var address, status, hostname string
	var port map[string]string
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		token, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return errFormat
		}
		switch v := token.(type) {
		case xml.StartElement:
			if len(path) == 0 {
				scanner := attribute(v, "scanner")
				if root || v.Name.Local != "nmaprun" || (scanner != "" && scanner != "nmap") {
					return errFormat
				}
				root = true
			}
			if len(path) >= 64 || len(v.Name.Local) > 256 {
				return errLimit
			}
			path = append(path, v.Name.Local)
			switch strings.Join(path, "/") {
			case "nmaprun", "nmaprun/host/hostnames", "nmaprun/host/ports", "nmaprun/runstats":
				// Containers of the observations below.
			case "nmaprun/target":
				if attribute(v, "status") == "skipped" {
					skippedTargets++
					r.Partial = true
				}
			case "nmaprun/host":
				hosts++
				if hosts > maxRows {
					return errLimit
				}
				address, status, hostname, hostPorts = "", "", "", 0
				if attribute(v, "timedout") == "true" {
					r.Partial = true
				}
			case "nmaprun/host/status":
				status = attribute(v, "state")
				if !slices.Contains([]string{"up", "down", "unknown", "skipped"}, status) {
					return errFormat
				}
			case "nmaprun/host/address":
				kind := attribute(v, "addrtype")
				if kind == "" {
					kind = "ipv4" // Default in Nmap's XML DTD.
				}
				if kind == "ipv4" || kind == "ipv6" {
					ip, err := netip.ParseAddr(attribute(v, "addr"))
					if err != nil || ip.Zone() != "" || (kind == "ipv4") != ip.Is4() {
						return errFormat
					}
					if address == "" {
						address = ip.String()
					}
				}
			case "nmaprun/host/hostnames/hostname":
				if hostname == "" {
					hostname = attribute(v, "name")
				}
			case "nmaprun/host/ports/port":
				hostPorts++
				proto := attribute(v, "protocol")
				n, err := strconv.ParseUint(attribute(v, "portid"), 10, 16)
				if err != nil || !slices.Contains([]string{"tcp", "udp", "sctp", "ip"}, proto) || (proto == "ip" && n > 255) {
					return errFormat
				}
				port = map[string]string{"address": address, "host": hostname, "host_state": status, "protocol": proto, "port": strconv.FormatUint(n, 10)}
			case "nmaprun/host/ports/port/state":
				state := attribute(v, "state")
				if !slices.Contains([]string{"open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered"}, state) {
					return errFormat
				}
				port["port_state"] = state
			case "nmaprun/host/ports/port/service":
				port["service"] = attribute(v, "name")
				port["product"] = attribute(v, "product")
				port["version"] = attribute(v, "version")
			case "nmaprun/runstats/finished":
				if finished {
					return errFormat
				}
				finished = true
				if attribute(v, "exit") != "success" {
					r.Partial = true
				}
			default:
				// Script output, OS guesses and other unselected subtrees can be large.
				if err := d.Skip(); err != nil {
					return errFormat
				}
				path = path[:len(path)-1]
			}
		case xml.EndElement:
			switch strings.Join(path, "/") {
			case "nmaprun/host/ports/port":
				if port["port_state"] == "" || address == "" {
					return errFormat
				}
				if err := r.add(Row{Ref: fmt.Sprintf("(/nmaprun/host[%d]/ports/port)[%d]", hosts, hostPorts), Fields: port}); err != nil {
					return err
				}
				ports++
			case "nmaprun/host":
				if address == "" {
					return errFormat
				}
				if status == "" {
					r.Partial = true
				}
				if hostPorts == 0 {
					if err := r.add(Row{Ref: fmt.Sprintf("/nmaprun/host[%d]", hosts), Fields: map[string]string{"address": address, "host": hostname, "host_state": status}}); err != nil {
						return err
					}
				}
			}
			path = path[:len(path)-1]
		case xml.CharData:
			if len(path) == 0 && len(bytes.TrimSpace(v)) != 0 {
				return errFormat
			}
		}
	}
	if !root || len(path) != 0 || (!finished && hosts == 0) {
		return errFormat
	}
	r.Partial = r.Partial || !finished
	r.Summary = fmt.Sprintf("%d host records and %d individually reported ports in the saved scan.", hosts, ports)
	if skippedTargets > 0 {
		r.Summary += fmt.Sprintf(" %d target specifications were skipped.", skippedTargets)
	}
	return nil
}
