/*
 * FloofOS - Fast Line-rate Offload On Fabric Operating System
 * Copyright (C) 2025 FloofOS Networks <dev@floofos.io>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License.
 */

package routing

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	peerNamePattern  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)
	mrtNamePattern   = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	symbolPattern    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	tablePattern     = regexp.MustCompile(`^[A-Za-z0-9_*?]+$`)
	ifnamePattern    = regexp.MustCompile(`^[A-Za-z0-9_.:@-]{1,15}$`)
	zonePattern      = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)
	ifpatternPattern = regexp.MustCompile(`^[A-Za-z0-9_.:@*?-]{1,64}$`)
	hostPattern      = regexp.MustCompile(`^[A-Za-z0-9.-]+$`)
	asSetPattern     = regexp.MustCompile(`^[A-Za-z0-9:_-]+$`)
	maxLength        = regexp.MustCompile(`max (\d+) characters`)
	prefixSuffix     = regexp.MustCompile(`^\{(\d+),(\d+)\}$`)
	lengthPattern    = regexp.MustCompile(`^/?(\d+)$`)
	lengthRange      = regexp.MustCompile(`^/?(\d+)-/?(\d+)$`)
	interfacePattern = regexp.MustCompile(`^[A-Za-z0-9_./:@-]{1,64}$`)
	ratePattern      = regexp.MustCompile(`^[1-9][0-9]{0,6}/(second|minute|hour)$`)
	TCPFlagNames     = []string{"fin", "syn", "rst", "psh", "ack", "urg", "ece", "cwr"}
)

const maxUint32 = 4294967295

func checkToken(node *Node, raw string) (string, error) {
	token := node.Token

	switch token.Kind {
	case Keyword:
		return raw, nil
	case Choice:
		for _, choice := range token.Choices {
			if raw == choice {
				return raw, nil
			}
		}
		return "", fmt.Errorf("expected %s", strings.Join(token.Choices, " or "))
	}

	if token.Ranged {
		return checkNumber(raw, token.Min, token.Max)
	}

	if token.Quoted {
		return checkQuoted(node, raw)
	}

	if strings.HasPrefix(raw, `"`) {
		return "", errors.New("quotes are not allowed here")
	}

	return checkPlaceholder(node, raw)
}

func checkPlaceholder(node *Node, raw string) (string, error) {
	parent := ""
	if node.Parent != nil {
		parent = node.Parent.Word
	}
	pattern := strings.Join(node.Pattern(), " ")

	switch node.Token.Text {
	case "NAME":
		if parent == "mrt" || parent == "station" {
			return matchPattern(raw, mrtNamePattern, "letters, digits and _ only")
		}
		return matchPattern(raw, peerNamePattern, "1-32 letters, digits, _ or -")
	case "GROUP":
		return matchPattern(raw, peerNamePattern, "1-32 letters, digits, _ or -")
	case "IPv4", "ROUTER-ID":
		return checkAddress(raw, 4, false)
	case "IPv6":
		return checkAddress(raw, 6, false)
	case "IP":
		return checkAddress(raw, 0, pattern == "protocols bgp peer * neighbor *")
	case "CIDR":
		return checkPrefix(raw, 0)
	case "ASN":
		return checkNumber(raw, 1, maxUint32)
	case "ASN-RANGE":
		return checkASNRange(raw)
	case "PREFIX-PATTERN":
		family := 0
		switch parent {
		case "ipv4":
			family = 4
		case "ipv6":
			family = 6
		}
		return checkPrefixPattern(raw, family)
	case "COMMUNITY":
		variables := parent == "action-community" || parent == "add-community"
		return CheckCommunity(raw, variables)
	case "VALUE":
		return checkBlocklistEntry(raw)
	case "URL":
		return checkURL(raw)
	case "PATH":
		if !strings.HasPrefix(raw, "/") {
			return "", errors.New("expected an absolute path")
		}
		return raw, nil
	case "HOST:PORT":
		return checkHostPort(raw)
	case "HOST":
		return matchPattern(raw, hostPattern, "expected a hostname")
	case "TEXT":
		return raw, nil
	case "PROTOCOL":
		return matchPattern(raw, symbolPattern, "expected a BIRD protocol name")
	case "TABLE":
		if strings.Contains(pattern, "mrt") {
			return matchPattern(raw, tablePattern, "expected a table name or pattern")
		}
		return matchPattern(raw, symbolPattern, "expected a table name")
	case "IFNAME":
		if strings.HasPrefix(pattern, "protocols ospf") || strings.HasPrefix(pattern, "protocols bfd") {
			return matchPattern(raw, ifpatternPattern, "expected an interface name or pattern")
		}
		return matchPattern(raw, ifnamePattern, "expected an interface name")
	case "AREA-ID":
		return checkArea(raw)
	case "KEY-ID":
		return checkNumber(raw, 0, 255)
	case "PORT":
		return checkNumber(raw, 1, 65535)
	case "ADDRESS":
		return checkAddressOrPrefix(raw)
	case "PREFIX-LIST", "FILTER":
		return matchPattern(raw, peerNamePattern, "1-32 letters, digits, _ or -")
	case "IP-PROTOCOL":
		if _, err := checkNumber(raw, 0, 255); err == nil {
			return raw, nil
		}
		if node.Leaf != nil && contains(splitChoices(node.Leaf.Row.Values), raw) {
			return raw, nil
		}
		return "", errors.New("expected a protocol name such as tcp or a number 0-255")
	case "PORT-RANGE":
		return checkPortRange(raw)
	case "RATE":
		return matchPattern(raw, ratePattern, "expected a rate such as 10/second, 100/minute or 1000/hour")
	case "TCP-FLAGS":
		return checkTCPFlags(raw)
	case "INTERFACE":
		return matchPattern(raw, interfacePattern, "expected a VPP interface name")
	case "LOCAL-PREF":
		return checkNumber(raw, 0, maxUint32)
	case "INT", "SECONDS", "MS", "MIN", "MAX":
		low, high := uint64(0), uint64(maxUint32)
		if node.Leaf != nil {
			if fields := strings.Fields(node.Leaf.Row.Values); len(fields) > 0 {
				if match := rangePattern.FindStringSubmatch(fields[0]); match != nil {
					low, _ = strconv.ParseUint(match[1], 10, 64)
					high, _ = strconv.ParseUint(match[2], 10, 64)
				}
			}
		}
		return checkNumber(raw, low, high)
	case "PERCENT":
		value, err := strconv.ParseFloat(raw, 64)
		if err != nil || value < 0 || value > 100 {
			return "", errors.New("expected a percentage between 0 and 100")
		}
		return raw, nil
	case "ID":
		if _, err := checkAddress(raw, 4, false); err == nil {
			return raw, nil
		}
		if _, err := checkNumber(raw, 0, maxUint32); err == nil {
			return raw, nil
		}
		return "", errors.New("expected an IPv4 address or an integer")
	case "AS-SET":
		return matchPattern(raw, asSetPattern, "expected an as-set name such as AS-EXAMPLE or RIPE::AS-EXAMPLE")
	case "SIZE":
		if raw == "normal" || raw == "large" {
			return raw, nil
		}
		if _, err := checkNumber(raw, 256, 65535); err == nil {
			return raw, nil
		}
		return "", errors.New("expected normal, large or 256-65535")
	case "/LEN":
		match := lengthPattern.FindStringSubmatch(raw)
		if match == nil {
			return "", errors.New("expected a prefix length such as /24")
		}
		return "/" + match[1], nil
	case "/MIN-/MAX":
		match := lengthRange.FindStringSubmatch(raw)
		if match == nil {
			return "", errors.New("expected a prefix length range such as /23-/24")
		}
		return "/" + match[1] + "-/" + match[2], nil
	case "REASON", "OPTION", "ROLE", "ACTION", "ALG", "TYPE", "METHOD":
		if node.Leaf == nil {
			return raw, nil
		}
		choices := splitChoices(node.Leaf.Row.Values)
		for _, choice := range choices {
			if raw == choice {
				return raw, nil
			}
		}
		return "", fmt.Errorf("expected %s", strings.Join(choices, ", "))
	}

	return raw, nil
}

func checkQuoted(node *Node, raw string) (string, error) {
	text, err := Unquote(raw)
	if err != nil {
		return "", err
	}

	switch node.Token.Text {
	case "URL":
		if _, err := checkURL(text); err != nil {
			return "", err
		}
	case "DATETIME":
		if _, err := time.Parse("2006-01-02 15:04:05", text); err != nil {
			return "", errors.New(`expected "YYYY-MM-DD hh:mm:ss"`)
		}
	}

	if node.Leaf != nil {
		if match := maxLength.FindStringSubmatch(node.Leaf.Row.Values); match != nil {
			limit, _ := strconv.Atoi(match[1])
			if len(text) > limit {
				return "", fmt.Errorf("at most %d characters", limit)
			}
		}
	}

	if text == "" {
		return "", errors.New("value is empty")
	}

	return Quote(text), nil
}

func Unquote(raw string) (string, error) {
	if !strings.HasPrefix(raw, `"`) {
		if strings.ContainsAny(raw, `"\`) {
			return "", errors.New("put the value in double quotes")
		}
		return raw, nil
	}

	if len(raw) < 2 || !strings.HasSuffix(raw, `"`) {
		return "", errors.New("missing closing quote")
	}

	var builder strings.Builder
	body := raw[1 : len(raw)-1]
	for position := 0; position < len(body); position++ {
		char := body[position]
		if char == '"' {
			return "", errors.New(`escape quotes inside the value as \"`)
		}
		if char != '\\' {
			builder.WriteByte(char)
			continue
		}
		position++
		if position >= len(body) {
			return "", errors.New("value ends with a backslash")
		}
		switch body[position] {
		case 'n':
			builder.WriteByte('\n')
		case '"', '\\':
			builder.WriteByte(body[position])
		default:
			return "", fmt.Errorf(`unknown escape \%c`, body[position])
		}
	}

	return builder.String(), nil
}

func Quote(text string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	return `"` + replacer.Replace(text) + `"`
}

func matchPattern(raw string, pattern *regexp.Regexp, message string) (string, error) {
	if !pattern.MatchString(raw) {
		return "", errors.New(message)
	}
	return raw, nil
}

func checkNumber(raw string, low, high uint64) (string, error) {
	value, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || value < low || value > high || strconv.FormatUint(value, 10) != raw {
		return "", fmt.Errorf("expected a number between %d and %d", low, high)
	}
	return raw, nil
}

func checkAddress(raw string, family int, zone bool) (string, error) {
	address, err := netip.ParseAddr(raw)
	if err != nil {
		return "", errors.New(familyName(family, "address"))
	}
	if address.Zone() != "" && !zone {
		return "", errors.New("an interface zone is not allowed here")
	}
	if address.Zone() != "" && !zonePattern.MatchString(address.Zone()) {
		return "", errors.New("expected an interface name after %")
	}
	if zone && address.Is6() && address.IsLinkLocalUnicast() && address.Zone() == "" {
		return "", fmt.Errorf("a link-local neighbor needs its interface, such as %s%%ge-1-0", address)
	}
	if family == 4 && !address.Is4() || family == 6 && !address.Is6() {
		return "", errors.New(familyName(family, "address"))
	}
	if address.Is4In6() {
		return "", errors.New(familyName(family, "address"))
	}
	return address.String(), nil
}

func checkPrefix(raw string, family int) (string, error) {
	prefix, err := netip.ParsePrefix(raw)
	if err != nil {
		return "", errors.New(familyName(family, "prefix such as 192.0.2.0/24"))
	}
	if prefix != prefix.Masked() {
		return "", fmt.Errorf("host bits are set, use %s", prefix.Masked())
	}
	if family == 4 && !prefix.Addr().Is4() || family == 6 && !prefix.Addr().Is6() {
		return "", errors.New(familyName(family, "prefix"))
	}
	return prefix.String(), nil
}

func checkAddressOrPrefix(raw string) (string, error) {
	if address, err := netip.ParseAddr(raw); err == nil && address.Zone() == "" && !address.Is4In6() {
		return address.String(), nil
	}
	prefix, err := netip.ParsePrefix(raw)
	if err != nil || prefix.Addr().Is4In6() {
		return "", errors.New("expected an IP address or a prefix such as 192.0.2.0/24")
	}
	if prefix != prefix.Masked() {
		return "", fmt.Errorf("host bits are set, use %s", prefix.Masked())
	}
	if prefix.IsSingleIP() {
		return prefix.Addr().String(), nil
	}
	return prefix.String(), nil
}

func checkPortRange(raw string) (string, error) {
	message := errors.New("expected a port 1-65535 or a range such as 1024-65535")
	low, high, ranged := strings.Cut(raw, "-")
	first, err := checkNumber(low, 1, 65535)
	if err != nil {
		return "", message
	}
	if !ranged {
		return first, nil
	}
	last, err := checkNumber(high, 1, 65535)
	if err != nil {
		return "", message
	}
	start, _ := strconv.Atoi(first)
	end, _ := strconv.Atoi(last)
	if start > end {
		return "", errors.New("the range start is above its end")
	}
	if start == end {
		return first, nil
	}
	return first + "-" + last, nil
}

func checkTCPFlags(raw string) (string, error) {
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		name := strings.TrimPrefix(part, "!")
		if !contains(TCPFlagNames, name) {
			return "", fmt.Errorf("unknown TCP flag `%s', expected %s, ! in front for a flag that must be clear", part, strings.Join(TCPFlagNames, ", "))
		}
		if seen[name] {
			return "", fmt.Errorf("flag %s is listed twice", name)
		}
		seen[name] = true
	}
	return raw, nil
}

func familyName(family int, what string) string {
	switch family {
	case 4:
		return "expected an IPv4 " + what
	case 6:
		return "expected an IPv6 " + what
	}
	return "expected an IP " + what
}

func checkASNRange(raw string) (string, error) {
	parts := strings.Split(raw, "..")
	if len(parts) > 2 {
		return "", errors.New("expected an ASN or a range such as 64512..65534")
	}
	var bounds []uint64
	for _, part := range parts {
		value, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return "", errors.New("expected an ASN or a range such as 64512..65534")
		}
		bounds = append(bounds, value)
	}
	if len(bounds) == 2 && bounds[0] > bounds[1] {
		return "", errors.New("the range start is above its end")
	}
	return raw, nil
}

func checkPrefixPattern(raw string, family int) (string, error) {
	base := raw
	suffix := ""
	if position := strings.IndexAny(raw, "+-{"); position > 0 {
		base, suffix = raw[:position], raw[position:]
	}

	canonical, err := checkPrefix(base, family)
	if err != nil {
		return "", err
	}

	if suffix == "" || suffix == "+" || suffix == "-" {
		return canonical + suffix, nil
	}

	match := prefixSuffix.FindStringSubmatch(suffix)
	if match == nil {
		return "", errors.New("expected CIDR, CIDR+, CIDR- or CIDR{min,max}")
	}

	prefix, _ := netip.ParsePrefix(canonical)
	low, _ := strconv.Atoi(match[1])
	high, _ := strconv.Atoi(match[2])
	if low < prefix.Bits() || low > high || high > prefix.Addr().BitLen() {
		return "", fmt.Errorf("expected %d <= min <= max <= %d", prefix.Bits(), prefix.Addr().BitLen())
	}
	return canonical + suffix, nil
}

func CheckCommunity(raw string, variables bool) (string, error) {
	parts := strings.Split(raw, ":")
	if len(parts) != 2 && len(parts) != 3 {
		return "", errors.New("expected a:b or a:b:c")
	}

	for index, part := range parts {
		if variables && index < 2 && (part == "local-as" || part == "peer-as") {
			continue
		}
		value, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return "", errors.New("expected a:b or a:b:c")
		}
		if len(parts) == 2 && value > 65535 {
			return "", errors.New("standard communities only hold 0-65535, use a large community (a:b:c) for 4-byte ASNs")
		}
	}

	return raw, nil
}

func checkBlocklistEntry(raw string) (string, error) {
	if strings.HasPrefix(raw, "AS") {
		if _, err := checkNumber(raw[2:], 0, maxUint32); err == nil {
			return raw, nil
		}
	}
	if _, err := checkNumber(raw, 0, maxUint32); err == nil {
		return raw, nil
	}
	if canonical, err := checkPrefix(raw, 0); err == nil {
		return canonical, nil
	}
	if canonical, err := checkAddress(raw, 0, false); err == nil {
		return canonical, nil
	}
	return "", errors.New("expected an ASN (AS65530 or 65530), a prefix or an IP address")
}

func checkURL(raw string) (string, error) {
	for _, scheme := range []string{"http://", "https://"} {
		if strings.HasPrefix(raw, scheme) && len(raw) > len(scheme) {
			return raw, nil
		}
	}
	return "", errors.New("expected an http:// or https:// URL")
}

func checkHostPort(raw string) (string, error) {
	host, port, err := net.SplitHostPort(raw)
	if err != nil || host == "" {
		return "", errors.New("expected host:port")
	}
	if _, err := checkNumber(port, 1, 65535); err != nil {
		return "", errors.New("expected host:port with a port between 1 and 65535")
	}
	return raw, nil
}

func checkArea(raw string) (string, error) {
	if _, err := checkNumber(raw, 0, maxUint32); err == nil {
		return raw, nil
	}
	if _, err := checkAddress(raw, 4, false); err == nil {
		return raw, nil
	}
	return "", errors.New("expected an area ID such as 0, 10 or 0.0.0.10")
}
