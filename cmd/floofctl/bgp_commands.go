package main

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

func isBGPCommand(args []string) bool {
	if len(args) < 2 {
		return false
	}
	if args[0] == "set" && args[1] == "bgp" {
		return true
	}
	if args[0] == "delete" && args[1] == "bgp" {
		return true
	}
	if args[0] == "edit" && args[1] == "bgp" {
		return true
	}
	return false
}

func handleBGPCommand(args []string) bool {
	if len(args) < 2 {
		return false
	}

	if bgpConfig == nil {
		initBGPConfig()
		loadBGPState()
	}

	switch args[0] {
	case "set":
		return handleSetBGP(args[2:])
	case "delete":
		return handleDeleteBGP(args[2:])
	case "edit":
		if len(args) >= 3 && args[2] == "raw" {
			editBGPConfigRaw()
			return true
		}
	}

	return false
}

func handleSetBGP(args []string) bool {
	if len(args) == 0 {
		fmt.Println("Usage: set bgp <command> [options]")
		return true
	}

	switch args[0] {
	case "asn":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp asn <number>")
			return true
		}
		asn, err := strconv.Atoi(args[1])
		if err != nil || asn < 1 || asn > 4294967295 {
			fmt.Println("Error: Invalid ASN (must be 1-4294967295)")
			return true
		}
		bgpConfig.Global.ASN = asn
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "router-id":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp router-id <ip-address>")
			return true
		}
		bgpConfig.Global.RouterID = args[1]
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "prefixes":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp prefixes <cidr>")
			return true
		}
		addToUniqueList(&bgpConfig.Global.Prefixes, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "local-communities":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp local-communities <community>")
			return true
		}
		addToUniqueList(&bgpConfig.Global.LocalCommunities, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "origin-communities":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp origin-communities <community>")
			return true
		}
		addToUniqueList(&bgpConfig.Global.OriginCommunities, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "prefix-communities":
		if len(args) < 3 {
			fmt.Println("Usage: set bgp prefix-communities <cidr> <community>")
			return true
		}
		if bgpConfig.Global.PrefixCommunities == nil {
			bgpConfig.Global.PrefixCommunities = make(map[string][]string)
		}
		bgpConfig.Global.PrefixCommunities[args[1]] = append(bgpConfig.Global.PrefixCommunities[args[1]], args[2])
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "authorized-providers":
		if len(args) < 3 {
			fmt.Println("Usage: set bgp authorized-providers <prefix> <asn>")
			return true
		}
		asn, err := strconv.Atoi(args[2])
		if err != nil {
			fmt.Println("Error: Invalid ASN")
			return true
		}
		if bgpConfig.Global.AuthorizedProviders == nil {
			bgpConfig.Global.AuthorizedProviders = make(map[string][]int)
		}
		bgpConfig.Global.AuthorizedProviders[args[1]] = append(bgpConfig.Global.AuthorizedProviders[args[1]], asn)
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "blocklist":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp blocklist <value>")
			return true
		}
		addToUniqueList(&bgpConfig.Global.Blocklist, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "blocklist-urls":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp blocklist-urls <url>")
			return true
		}
		addToUniqueList(&bgpConfig.Global.BlocklistURLs, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "blocklist-files":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp blocklist-files <path>")
			return true
		}
		addToUniqueList(&bgpConfig.Global.BlocklistFiles, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "bogon-asns":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp bogon-asns <asn>")
			return true
		}
		addToUniqueList(&bgpConfig.Global.BogonASNs, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "transit-asns":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp transit-asns <asn>")
			return true
		}
		asn, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid ASN")
			return true
		}
		addToUniqueIntList(&bgpConfig.Global.TransitASNs, asn)
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "rtr-server":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp rtr-server <server:port>")
			return true
		}
		bgpConfig.Global.RTRServer = args[1]
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "irr-server":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp irr-server <server>")
			return true
		}
		bgpConfig.Global.IRRServer = args[1]
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "irr-query-timeout":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp irr-query-timeout <seconds>")
			return true
		}
		timeout, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid timeout value")
			return true
		}
		bgpConfig.Global.IRRQueryTimeout = timeout
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "bgpq-args":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp bgpq-args \"<arguments>\"")
			return true
		}
		bgpConfig.Global.BGPQArgs = strings.Trim(strings.Join(args[1:], " "), "\"")
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "peeringdb-api-key":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp peeringdb-api-key \"<key>\"")
			return true
		}
		bgpConfig.Global.PeeringDBAPIKey = strings.Trim(strings.Join(args[1:], " "), "\"")
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "peeringdb-url":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp peeringdb-url <url>")
			return true
		}
		bgpConfig.Global.PeeringDBURL = strings.Trim(args[1], "\"")
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "peeringdb-query-timeout":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp peeringdb-query-timeout <seconds>")
			return true
		}
		timeout, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid timeout value")
			return true
		}
		bgpConfig.Global.PeeringDBQueryTimeout = timeout
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "peeringdb-cache":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		bgpConfig.Global.PeeringDBCache = &val
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "accept-default":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		bgpConfig.Global.AcceptDefault = &val
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "default-route":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		bgpConfig.Global.DefaultRoute = &val
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "merge-paths":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		bgpConfig.Global.MergePaths = &val
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "keep-filtered":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		bgpConfig.Global.KeepFiltered = &val
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "rpki-enable":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		bgpConfig.Global.RPKIEnable = &val
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "blackhole-bogon-asns":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		bgpConfig.Global.BlackholeBogonASNs = &val
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "no-announce":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		bgpConfig.Global.NoAnnounce = &val
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "no-accept":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		bgpConfig.Global.NoAccept = &val
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "stun":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		bgpConfig.Global.Stun = &val
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "source4":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp source4 <ipv4-address>")
			return true
		}
		bgpConfig.Global.Source4 = args[1]
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "source6":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp source6 <ipv6-address>")
			return true
		}
		bgpConfig.Global.Source6 = args[1]
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "confederation":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp confederation <number>")
			return true
		}
		val, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid confederation value")
			return true
		}
		bgpConfig.Global.Confederation = val
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "raw-config":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp raw-config \"<bird-config>\"")
			return true
		}
		bgpConfig.Global.GlobalConfig = strings.Trim(strings.Join(args[1:], " "), "\"")
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "bogons4":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp bogons4 <cidr>")
			return true
		}
		addToUniqueList(&bgpConfig.Global.Bogons4, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "bogons6":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp bogons6 <cidr>")
			return true
		}
		addToUniqueList(&bgpConfig.Global.Bogons6, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "system":
		return handleSetBGPSystem(args[1:])

	case "policy":
		return handleSetBGPPolicy(args[1:])

	case "peer":
		return handleSetBGPPeer(args[1:])
	}

	fmt.Printf("unknown input '%s?'\n", args[0])
	return true
}

func handleSetBGPSystem(args []string) bool {
	if len(args) < 2 {
		fmt.Println("Usage: set bgp system <kernel|mrt|optimizer> <options>")
		return true
	}

	switch args[0] {
	case "kernel":
		if bgpConfig.Global.Kernel == nil {
			bgpConfig.Global.Kernel = &BGPKernel{}
		}
		return handleSetBGPKernel(args[1:])
	case "mrt":
		return handleSetBGPMRT(args[1:])
	case "optimizer":
		if bgpConfig.Global.Optimizer == nil {
			bgpConfig.Global.Optimizer = &BGPOptimizer{}
		}
		return handleSetBGPOptimizer(args[1:])
	}

	fmt.Printf("unknown input '%s?'\n", args[0])
	return true
}

func handleSetBGPKernel(args []string) bool {
	if len(args) == 0 {
		fmt.Println("Usage: set bgp system kernel <learn|export|table|scan-time|...>")
		return true
	}

	k := bgpConfig.Global.Kernel

	switch args[0] {
	case "learn":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		k.Learn = &val
	case "export":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		k.Export = &val
	case "table":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp system kernel table <number>")
			return true
		}
		table, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid table number")
			return true
		}
		k.Table = table
	case "scan-time":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp system kernel scan-time <seconds>")
			return true
		}
		val, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid scan-time value")
			return true
		}
		k.ScanTime = val
	case "reject-connected":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		k.RejectConnected = &val
	case "accept4":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp system kernel accept4 <protocol>")
			return true
		}
		addToUniqueList(&k.Accept4, args[1])
	case "accept6":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp system kernel accept6 <protocol>")
			return true
		}
		addToUniqueList(&k.Accept6, args[1])
	case "reject4":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp system kernel reject4 <protocol>")
			return true
		}
		addToUniqueList(&k.Reject4, args[1])
	case "reject6":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp system kernel reject6 <protocol>")
			return true
		}
		addToUniqueList(&k.Reject6, args[1])
	case "statics":
		if len(args) < 3 {
			fmt.Println("Usage: set bgp system kernel statics <network> <gateway>")
			return true
		}
		if _, _, err := net.ParseCIDR(args[1]); err != nil {
			fmt.Printf("Error: Invalid prefix '%s', expected <address>/<length>\n", args[1])
			return true
		}
		if net.ParseIP(strings.SplitN(args[2], "%", 2)[0]) == nil {
			fmt.Printf("Error: Invalid gateway '%s'\n", args[2])
			return true
		}
		if k.Statics == nil {
			k.Statics = make(map[string]string)
		}
		k.Statics[args[1]] = args[2]
	case "srd-communities":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp system kernel srd-communities <community>")
			return true
		}
		addToUniqueList(&k.SRDCommunities, args[1])
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}

	hasUnsavedChanges = true
	saveBGPState()
	return true
}

func handleSetBGPMRT(args []string) bool {
	if len(args) < 2 {
		fmt.Println("Usage: set bgp system mrt <file|interval|table> <value>")
		return true
	}

	fmt.Println("MRT configuration not yet fully implemented")
	return true
}

func handleSetBGPOptimizer(args []string) bool {
	if len(args) == 0 {
		fmt.Println("Usage: set bgp system optimizer <targets|latency-threshold|...>")
		return true
	}

	o := bgpConfig.Global.Optimizer

	switch args[0] {
	case "targets":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp system optimizer targets <ip>")
			return true
		}
		addToUniqueList(&o.Targets, args[1])
	case "latency-threshold":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp system optimizer latency-threshold <ms>")
			return true
		}
		val, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid latency threshold")
			return true
		}
		o.LatencyThreshold = val
	case "packet-loss-threshold":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp system optimizer packet-loss-threshold <percent>")
			return true
		}
		val, err := strconv.ParseFloat(args[1], 64)
		if err != nil {
			fmt.Println("Error: Invalid packet loss threshold")
			return true
		}
		o.PacketLossThreshold = val
	case "modifier":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp system optimizer modifier <value>")
			return true
		}
		val, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid modifier value")
			return true
		}
		o.Modifier = val
	case "probe-count":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp system optimizer probe-count <number>")
			return true
		}
		val, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid probe count")
			return true
		}
		o.ProbeCount = val
	case "probe-timeout":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp system optimizer probe-timeout <seconds>")
			return true
		}
		val, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid probe timeout")
			return true
		}
		o.ProbeTimeout = val
	case "probe-interval":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp system optimizer probe-interval <seconds>")
			return true
		}
		val, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid probe interval")
			return true
		}
		o.ProbeInterval = val
	case "cache-size":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp system optimizer cache-size <number>")
			return true
		}
		val, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid cache size")
			return true
		}
		o.CacheSize = val
	case "probe-udp":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		o.ProbeUDP = &val
	case "exit-on-cache-full":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		o.ExitOnCacheFull = &val
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}

	hasUnsavedChanges = true
	saveBGPState()
	return true
}

func handleSetBGPPolicy(args []string) bool {
	if len(args) < 2 {
		fmt.Println("Usage: set bgp policy <name> <group> <command> [value]")
		return true
	}

	policyName := args[0]

	if bgpConfig.Templates == nil {
		bgpConfig.Templates = make(map[string]*BGPPeer)
	}

	if bgpConfig.Templates[policyName] == nil {
		bgpConfig.Templates[policyName] = &BGPPeer{}
	}

	peer := bgpConfig.Templates[policyName]
	return handlePeerOptions(peer, args[1:])
}

func handleSetBGPPeer(args []string) bool {
	if len(args) < 2 {
		fmt.Println("Usage: set bgp peer <name> <command> [value]")
		return true
	}

	peerName := args[0]

	if bgpConfig.Peers == nil {
		bgpConfig.Peers = make(map[string]*BGPPeer)
	}

	if bgpConfig.Peers[peerName] == nil {
		bgpConfig.Peers[peerName] = &BGPPeer{}
	}

	peer := bgpConfig.Peers[peerName]
	return handlePeerBasicOrGrouped(peer, args[1:])
}

func handlePeerBasicOrGrouped(peer *BGPPeer, args []string) bool {
	if len(args) == 0 {
		return true
	}

	switch args[0] {
	case "policy":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp peer <name> policy <policy-name>")
			return true
		}
		peer.Template = args[1]
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "remote-as":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp peer <name> remote-as <asn>")
			return true
		}
		asn, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid ASN")
			return true
		}
		peer.ASN = asn
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "neighbor":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp peer <name> neighbor <ip>")
			return true
		}
		addToUniqueList(&peer.Neighbors, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "description":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp peer <name> description \"<description>\"")
			return true
		}
		peer.Description = strings.Trim(strings.Join(args[1:], " "), "\"")
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "tags":
		if len(args) < 2 {
			fmt.Println("Usage: set bgp peer <name> tags <tag>")
			return true
		}
		addToUniqueList(&peer.Tags, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "shutdown":
		val := true
		peer.Disabled = &val
		hasUnsavedChanges = true
		saveBGPState()
		return true
	}

	return handlePeerOptions(peer, args)
}

func handlePeerOptions(peer *BGPPeer, args []string) bool {
	if len(args) == 0 {
		return true
	}

	group := args[0]

	switch group {
	case "session":
		return handlePeerSession(peer, args[1:])
	case "route":
		return handlePeerRoute(peer, args[1:])
	case "community":
		return handlePeerCommunity(peer, args[1:])
	case "filter":
		return handlePeerFilter(peer, args[1:])
	case "limit":
		return handlePeerLimit(peer, args[1:])
	case "security":
		return handlePeerSecurity(peer, args[1:])
	case "role":
		return handlePeerRole(peer, args[1:])
	case "capability":
		return handlePeerCapability(peer, args[1:])
	case "hook":
		return handlePeerHook(peer, args[1:])
	}

	fmt.Printf("unknown input `%s?'\n", group)
	return true
}

func handlePeerSession(peer *BGPPeer, args []string) bool {
	if len(args) == 0 {
		fmt.Println("Usage: set bgp peer/policy <name> session <option> [value]")
		return true
	}

	switch args[0] {
	case "password":
		if len(args) < 2 {
			fmt.Println("Usage: ... session password \"<password>\"")
			return true
		}
		peer.Password = strings.Trim(strings.Join(args[1:], " "), "\"")
	case "multihop":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.Multihop = &val
	case "passive":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.Passive = &val
	case "direct":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.Direct = &val
	case "listen4":
		if len(args) < 2 {
			fmt.Println("Usage: ... session listen4 <ipv4>")
			return true
		}
		peer.Listen4 = args[1]
	case "listen6":
		if len(args) < 2 {
			fmt.Println("Usage: ... session listen6 <ipv6>")
			return true
		}
		peer.Listen6 = args[1]
	case "local-port":
		if len(args) < 2 {
			fmt.Println("Usage: ... session local-port <port>")
			return true
		}
		port, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid port")
			return true
		}
		peer.LocalPort = port
	case "neighbor-port":
		if len(args) < 2 {
			fmt.Println("Usage: ... session neighbor-port <port>")
			return true
		}
		port, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid port")
			return true
		}
		peer.NeighborPort = port
	case "bfd":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.BFD = &val
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}

	hasUnsavedChanges = true
	saveBGPState()
	return true
}

func handlePeerRoute(peer *BGPPeer, args []string) bool {
	if len(args) == 0 {
		fmt.Println("Usage: set bgp peer/policy <name> route <option> [value]")
		return true
	}

	switch args[0] {
	case "local-pref":
		if len(args) < 2 {
			fmt.Println("Usage: ... route local-pref <value>")
			return true
		}
		val, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid local-pref value")
			return true
		}
		peer.LocalPref = val
	case "local-pref4":
		if len(args) < 2 {
			fmt.Println("Usage: ... route local-pref4 <value>")
			return true
		}
		val, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid local-pref4 value")
			return true
		}
		peer.LocalPref4 = val
	case "local-pref6":
		if len(args) < 2 {
			fmt.Println("Usage: ... route local-pref6 <value>")
			return true
		}
		val, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid local-pref6 value")
			return true
		}
		peer.LocalPref6 = val
	case "default-local-pref":
		if len(args) < 2 {
			fmt.Println("Usage: ... route default-local-pref <value>")
			return true
		}
		val, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid default-local-pref value")
			return true
		}
		peer.DefaultLocalPref = val
	case "allow-local-as":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.AllowLocalAS = &val
	case "remove-private-asns":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.RemovePrivateASNs = &val
	case "prefer-older-routes":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.PreferOlderRoutes = &val
	case "announce-default":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.AnnounceDefault = &val
	case "announce-originated":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.AnnounceOriginated = &val
	case "announce-all":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.AnnounceAll = &val
	case "next-hop-self":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.NextHopSelf = &val
	case "next-hop-self-ebgp":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.NextHopSelfEBGP = &val
	case "next-hop-self-ibgp":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.NextHopSelfIBGP = &val
	case "prepends":
		if len(args) < 2 {
			fmt.Println("Usage: ... route prepends <count>")
			return true
		}
		val, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid prepends value")
			return true
		}
		peer.Prepends = val
	case "prepend-path":
		if len(args) < 2 {
			fmt.Println("Usage: ... route prepend-path <asn>")
			return true
		}
		asn, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid ASN")
			return true
		}
		addToUniqueIntList(&peer.PrependPath, asn)
	case "clear-path":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.ClearPath = &val
	case "transit-lock":
		if len(args) < 2 {
			fmt.Println("Usage: ... route transit-lock <asn>")
			return true
		}
		addToUniqueList(&peer.TransitLock, args[1])
	case "as-prefs":
		if len(args) < 3 {
			fmt.Println("Usage: ... route as-prefs <asn> <pref>")
			return true
		}
		asn, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid ASN")
			return true
		}
		pref, err := strconv.Atoi(args[2])
		if err != nil {
			fmt.Println("Error: Invalid preference value")
			return true
		}
		if peer.ASPrefs == nil {
			peer.ASPrefs = make(map[int]int)
		}
		peer.ASPrefs[asn] = pref
	case "import-next-hop":
		if len(args) < 2 {
			fmt.Println("Usage: ... route import-next-hop <ip>")
			return true
		}
		peer.ImportNextHop = args[1]
	case "export-next-hop":
		if len(args) < 2 {
			fmt.Println("Usage: ... route export-next-hop <ip>")
			return true
		}
		peer.ExportNextHop = args[1]
	case "set-local-pref":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.SetLocalPref = &val
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}

	hasUnsavedChanges = true
	saveBGPState()
	return true
}

func handlePeerCommunity(peer *BGPPeer, args []string) bool {
	if len(args) == 0 {
		fmt.Println("Usage: set bgp peer/policy <name> community <option> [value]")
		return true
	}

	switch args[0] {
	case "add-on-import":
		if len(args) < 2 {
			fmt.Println("Usage: ... community add-on-import <community>")
			return true
		}
		addToUniqueList(&peer.AddOnImport, args[1])
	case "add-on-export":
		if len(args) < 2 {
			fmt.Println("Usage: ... community add-on-export <community>")
			return true
		}
		addToUniqueList(&peer.AddOnExport, args[1])
	case "announce":
		if len(args) < 2 {
			fmt.Println("Usage: ... community announce <community>")
			return true
		}
		addToUniqueList(&peer.Announce, args[1])
	case "remove-communities":
		if len(args) < 2 {
			fmt.Println("Usage: ... community remove-communities <community>")
			return true
		}
		addToUniqueList(&peer.RemoveCommunities, args[1])
	case "remove-all-communities":
		if len(args) < 2 {
			fmt.Println("Usage: ... community remove-all-communities <asn>")
			return true
		}
		asn, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid ASN")
			return true
		}
		peer.RemoveAllCommunities = asn
	case "prefix-communities":
		if len(args) < 3 {
			fmt.Println("Usage: ... community prefix-communities <cidr> <community>")
			return true
		}
		if peer.PrefixCommunities == nil {
			peer.PrefixCommunities = make(map[string][]string)
		}
		peer.PrefixCommunities[args[1]] = append(peer.PrefixCommunities[args[1]], args[2])
	case "interpret-communities":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.InterpretCommunities = &val
	case "allow-blackhole-community":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.AllowBlackholeCommunity = &val
	case "blackhole-in":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.BlackholeIn = &val
	case "blackhole-out":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.BlackholeOut = &val
	case "community-prefs":
		if len(args) < 3 {
			fmt.Println("Usage: ... community community-prefs <community> <pref>")
			return true
		}
		pref, err := strconv.Atoi(args[2])
		if err != nil {
			fmt.Println("Error: Invalid preference value")
			return true
		}
		if peer.CommunityPrefs == nil {
			peer.CommunityPrefs = make(map[string]int)
		}
		peer.CommunityPrefs[args[1]] = pref
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}

	hasUnsavedChanges = true
	saveBGPState()
	return true
}

func handlePeerFilter(peer *BGPPeer, args []string) bool {
	if len(args) == 0 {
		fmt.Println("Usage: set bgp peer/policy <name> filter <option> [value]")
		return true
	}

	switch args[0] {
	case "filter-rpki":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.FilterRPKI = &val
	case "filter-irr":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.FilterIRR = &val
	case "filter-bogon-routes":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.FilterBogonRoutes = &val
	case "filter-bogon-asns":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.FilterBogonASNs = &val
	case "filter-transit-asns":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.FilterTransitASNs = &val
	case "filter-as-set":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.FilterASSet = &val
	case "filter-blocklist":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.FilterBlocklist = &val
	case "filter-prefix-length":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.FilterPrefixLength = &val
	case "filter-max-prefix":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.FilterMaxPrefix = &val
	case "filter-never-via-route-servers":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.FilterNeverViaRouteServers = &val
	case "filter-aspa":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.FilterASPA = &val
	case "strict-rpki":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.StrictRPKI = &val
	case "irr-accept-child-prefixes":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.IRRAcceptChildPrefixes = &val
	case "dont-announce":
		if len(args) < 2 {
			fmt.Println("Usage: ... filter dont-announce <cidr>")
			return true
		}
		addToUniqueList(&peer.DontAnnounce, args[1])
	case "only-announce":
		if len(args) < 2 {
			fmt.Println("Usage: ... filter only-announce <cidr>")
			return true
		}
		addToUniqueList(&peer.OnlyAnnounce, args[1])
	case "prefixes":
		if len(args) < 2 {
			fmt.Println("Usage: ... filter prefixes <cidr>")
			return true
		}
		addToUniqueList(&peer.Prefixes, args[1])
	case "as-set":
		if len(args) < 2 {
			fmt.Println("Usage: ... filter as-set <as-set>")
			return true
		}
		peer.ASSet = args[1]
	case "as-set-members":
		if len(args) < 2 {
			fmt.Println("Usage: ... filter as-set-members <asn>")
			return true
		}
		asn, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid ASN")
			return true
		}
		addToUniqueIntList(&peer.ASSetMembers, asn)
	case "dont-receive":
		if len(args) < 2 {
			fmt.Println("Usage: ... filter dont-receive <cidr>")
			return true
		}
		addToUniqueList(&peer.DontReceive, args[1])
	case "only-receive":
		if len(args) < 2 {
			fmt.Println("Usage: ... filter only-receive <cidr>")
			return true
		}
		addToUniqueList(&peer.OnlyReceive, args[1])
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}

	hasUnsavedChanges = true
	saveBGPState()
	return true
}

func handlePeerLimit(peer *BGPPeer, args []string) bool {
	if len(args) == 0 {
		fmt.Println("Usage: set bgp peer/policy <name> limit <option> [value]")
		return true
	}

	switch args[0] {
	case "import-limit4":
		if len(args) < 2 {
			fmt.Println("Usage: ... limit import-limit4 <number>")
			return true
		}
		val, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid limit value")
			return true
		}
		peer.ImportLimit4 = val
	case "import-limit6":
		if len(args) < 2 {
			fmt.Println("Usage: ... limit import-limit6 <number>")
			return true
		}
		val, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid limit value")
			return true
		}
		peer.ImportLimit6 = val
	case "import-limit-violation":
		if len(args) < 2 {
			fmt.Println("Usage: ... limit import-limit-violation <action>")
			return true
		}
		peer.ImportLimitViolation = args[1]
	case "receive-limit4":
		if len(args) < 2 {
			fmt.Println("Usage: ... limit receive-limit4 <number>")
			return true
		}
		val, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid limit value")
			return true
		}
		peer.ReceiveLimit4 = val
	case "receive-limit6":
		if len(args) < 2 {
			fmt.Println("Usage: ... limit receive-limit6 <number>")
			return true
		}
		val, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid limit value")
			return true
		}
		peer.ReceiveLimit6 = val
	case "receive-limit-violation":
		if len(args) < 2 {
			fmt.Println("Usage: ... limit receive-limit-violation <action>")
			return true
		}
		peer.ReceiveLimitViolation = args[1]
	case "export-limit4":
		if len(args) < 2 {
			fmt.Println("Usage: ... limit export-limit4 <number>")
			return true
		}
		val, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid limit value")
			return true
		}
		peer.ExportLimit4 = val
	case "export-limit6":
		if len(args) < 2 {
			fmt.Println("Usage: ... limit export-limit6 <number>")
			return true
		}
		val, err := strconv.Atoi(args[1])
		if err != nil {
			fmt.Println("Error: Invalid limit value")
			return true
		}
		peer.ExportLimit6 = val
	case "export-limit-violation":
		if len(args) < 2 {
			fmt.Println("Usage: ... limit export-limit-violation <action>")
			return true
		}
		peer.ExportLimitViolation = args[1]
	case "auto-import-limits":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.AutoImportLimits = &val
	case "auto-as-set":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.AutoASSet = &val
	case "auto-as-set-members":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.AutoASSetMembers = &val
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}

	hasUnsavedChanges = true
	saveBGPState()
	return true
}

func handlePeerSecurity(peer *BGPPeer, args []string) bool {
	if len(args) == 0 {
		fmt.Println("Usage: set bgp peer/policy <name> security <option>")
		return true
	}

	switch args[0] {
	case "enforce-first-as":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.EnforceFirstAS = &val
	case "enforce-peer-nexthop":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.EnforcePeerNexthop = &val
	case "force-peer-nexthop":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.ForcePeerNexthop = &val
	case "ttl-security":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.TTLSecurity = &val
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}

	hasUnsavedChanges = true
	saveBGPState()
	return true
}

func handlePeerRole(peer *BGPPeer, args []string) bool {
	if len(args) == 0 {
		fmt.Println("Usage: set bgp peer/policy <name> role <option> [value]")
		return true
	}

	switch args[0] {
	case "route-reflector":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.RRClient = &val
	case "route-server":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.RSClient = &val
	case "confederation-member":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.ConfederationMember = &val
	case "role":
		if len(args) < 2 {
			fmt.Println("Usage: ... role role <provider|rs|rs-client|customer|peer>")
			return true
		}
		peer.Role = args[1]
	case "require-roles":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.RequireRoles = &val
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}

	hasUnsavedChanges = true
	saveBGPState()
	return true
}

func handlePeerCapability(peer *BGPPeer, args []string) bool {
	if len(args) == 0 {
		fmt.Println("Usage: set bgp peer/policy <name> capability <option>")
		return true
	}

	switch args[0] {
	case "add-path-tx":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.AddPathTX = &val
	case "add-path-rx":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.AddPathRX = &val
	case "honor-graceful-shutdown":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.HonorGracefulShutdown = &val
	case "mp-unicast-46":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.MPUnicast46 = &val
	case "advertise-hostname":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.AdvertiseHostname = &val
	case "disable-after-error":
		val := true
		if len(args) > 1 && args[1] == "disable" {
			val = false
		}
		peer.DisableAfterError = &val
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}

	hasUnsavedChanges = true
	saveBGPState()
	return true
}

func handlePeerHook(peer *BGPPeer, args []string) bool {
	if len(args) < 2 {
		fmt.Println("Usage: set bgp peer/policy <name> hook <option> \"<value>\"")
		return true
	}

	value := strings.Trim(strings.Join(args[1:], " "), "\"")

	switch args[0] {
	case "session-global":
		peer.SessionGlobal = value
	case "pre-import-filter":
		peer.PreImportFilter = value
	case "post-import-filter":
		peer.PostImportFilter = value
	case "pre-import-accept":
		peer.PreImportAccept = value
	case "pre-export":
		peer.PreExport = value
	case "pre-export-final":
		peer.PreExportFinal = value
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}

	hasUnsavedChanges = true
	saveBGPState()
	return true
}

func handleDeleteBGP(args []string) bool {
	if len(args) == 0 {
		fmt.Println("Usage: delete bgp <command> [options]")
		return true
	}

	switch args[0] {
	case "peer":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> [option]")
			return true
		}
		peerName := args[1]
		if bgpConfig.Peers == nil || bgpConfig.Peers[peerName] == nil {
			fmt.Printf("BGP peer '%s' not found\n", peerName)
			return true
		}

		if len(args) == 2 {
			delete(bgpConfig.Peers, peerName)
			hasUnsavedChanges = true
			saveBGPState()
			fmt.Printf("BGP peer '%s' deleted\n", peerName)
			return true
		}

		return handleDeleteBGPPeerOption(peerName, args[2:])

	case "template", "policy":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> [option]")
			return true
		}
		policyName := args[1]
		if bgpConfig.Templates == nil || bgpConfig.Templates[policyName] == nil {
			fmt.Printf("BGP policy '%s' not found\n", policyName)
			return true
		}

		if len(args) == 2 {
			delete(bgpConfig.Templates, policyName)
			hasUnsavedChanges = true
			saveBGPState()
			fmt.Printf("BGP policy '%s' deleted\n", policyName)
			return true
		}

		return handleDeleteBGPPolicyOption(policyName, args[2:])

	case "system":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp system <kernel|optimizer> [option]")
			return true
		}
		return handleDeleteBGPSystem(args[1:])

	case "prefixes":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp prefixes <cidr>")
			return true
		}
		removeFromList(&bgpConfig.Global.Prefixes, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "local-communities":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp local-communities <community>")
			return true
		}
		removeFromList(&bgpConfig.Global.LocalCommunities, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "accept-default":
		bgpConfig.Global.AcceptDefault = nil
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "default-route":
		bgpConfig.Global.DefaultRoute = nil
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "merge-paths":
		bgpConfig.Global.MergePaths = nil
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "keep-filtered":
		bgpConfig.Global.KeepFiltered = nil
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "rpki-enable":
		bgpConfig.Global.RPKIEnable = nil
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "peeringdb-cache":
		bgpConfig.Global.PeeringDBCache = nil
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "blackhole-bogon-asns":
		bgpConfig.Global.BlackholeBogonASNs = nil
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "no-announce":
		bgpConfig.Global.NoAnnounce = nil
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "no-accept":
		bgpConfig.Global.NoAccept = nil
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "stun":
		bgpConfig.Global.Stun = nil
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "asn":
		oldASN := bgpConfig.Global.ASN
		bgpConfig.Global.ASN = 0
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP ASN %d removed\n", oldASN)
		return true

	case "router-id":
		oldValue := bgpConfig.Global.RouterID
		bgpConfig.Global.RouterID = ""
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP router-id '%s' removed\n", oldValue)
		return true

	case "rtr-server":
		oldValue := bgpConfig.Global.RTRServer
		bgpConfig.Global.RTRServer = ""
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP rtr-server '%s' removed\n", oldValue)
		return true

	case "irr-server":
		oldValue := bgpConfig.Global.IRRServer
		bgpConfig.Global.IRRServer = ""
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP irr-server '%s' removed\n", oldValue)
		return true

	case "source4":
		oldValue := bgpConfig.Global.Source4
		bgpConfig.Global.Source4 = ""
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP source4 '%s' removed\n", oldValue)
		return true

	case "source6":
		oldValue := bgpConfig.Global.Source6
		bgpConfig.Global.Source6 = ""
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP source6 '%s' removed\n", oldValue)
		return true

	case "origin-communities":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp origin-communities <community>")
			return true
		}
		removeFromList(&bgpConfig.Global.OriginCommunities, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "prefix-communities":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp prefix-communities <cidr> [community]")
			return true
		}
		if bgpConfig.Global.PrefixCommunities == nil {
			return true
		}
		cidr := args[1]
		if len(args) == 2 {
			delete(bgpConfig.Global.PrefixCommunities, cidr)
		} else {
			if comms, ok := bgpConfig.Global.PrefixCommunities[cidr]; ok {
				removeFromList(&comms, args[2])
				if len(comms) == 0 {
					delete(bgpConfig.Global.PrefixCommunities, cidr)
				} else {
					bgpConfig.Global.PrefixCommunities[cidr] = comms
				}
			}
		}
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "authorized-providers":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp authorized-providers <origin-asn> [provider-asn]")
			return true
		}
		if bgpConfig.Global.AuthorizedProviders == nil {
			return true
		}
		originASN := args[1]
		if len(args) == 2 {
			delete(bgpConfig.Global.AuthorizedProviders, originASN)
		} else {
			if providers, ok := bgpConfig.Global.AuthorizedProviders[originASN]; ok {
				providerASN, _ := strconv.Atoi(args[2])
				newProviders := []int{}
				for _, p := range providers {
					if p != providerASN {
						newProviders = append(newProviders, p)
					}
				}
				if len(newProviders) == 0 {
					delete(bgpConfig.Global.AuthorizedProviders, originASN)
				} else {
					bgpConfig.Global.AuthorizedProviders[originASN] = newProviders
				}
			}
		}
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "blocklist":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp blocklist <value>")
			return true
		}
		removeFromList(&bgpConfig.Global.Blocklist, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "blocklist-urls":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp blocklist-urls <url>")
			return true
		}
		removeFromList(&bgpConfig.Global.BlocklistURLs, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "blocklist-files":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp blocklist-files <path>")
			return true
		}
		removeFromList(&bgpConfig.Global.BlocklistFiles, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "bogon-asns":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp bogon-asns <asn>")
			return true
		}
		removeFromList(&bgpConfig.Global.BogonASNs, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "transit-asns":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp transit-asns <asn>")
			return true
		}
		asn, _ := strconv.Atoi(args[1])
		newList := []int{}
		for _, a := range bgpConfig.Global.TransitASNs {
			if a != asn {
				newList = append(newList, a)
			}
		}
		bgpConfig.Global.TransitASNs = newList
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "bogons4":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp bogons4 <cidr>")
			return true
		}
		removeFromList(&bgpConfig.Global.Bogons4, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "bogons6":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp bogons6 <cidr>")
			return true
		}
		removeFromList(&bgpConfig.Global.Bogons6, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "confederation":
		bgpConfig.Global.Confederation = 0
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Println("BGP confederation deleted")
		return true

	case "irr-query-timeout":
		bgpConfig.Global.IRRQueryTimeout = 0
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "bgpq-args":
		bgpConfig.Global.BGPQArgs = ""
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "peeringdb-api-key":
		bgpConfig.Global.PeeringDBAPIKey = ""
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "peeringdb-url":
		bgpConfig.Global.PeeringDBURL = ""
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "peeringdb-query-timeout":
		bgpConfig.Global.PeeringDBQueryTimeout = 0
		hasUnsavedChanges = true
		saveBGPState()
		return true

	case "raw-config":
		bgpConfig.Global.GlobalConfig = ""
		hasUnsavedChanges = true
		saveBGPState()
		return true
	}

	fmt.Printf("unknown input '%s?'\n", args[0])
	return true
}

func handleDeleteBGPPeerOption(peerName string, args []string) bool {
	if len(args) == 0 {
		return true
	}

	peer := bgpConfig.Peers[peerName]
	option := args[0]

	switch option {
	case "neighbor":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> neighbor <ip>")
			fmt.Println("Specify the neighbor IP to remove")
			return true
		}
		removeFromList(&peer.Neighbors, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' neighbor '%s' removed\n", peerName, args[1])
		return true
	case "remote-as", "asn":
		peer.ASN = 0
	case "description":
		peer.Description = ""
	case "password":
		peer.Password = ""
	case "local-pref":
		peer.LocalPref = 0
	case "local-pref4":
		peer.LocalPref4 = 0
	case "local-pref6":
		peer.LocalPref6 = 0
	case "prepends":
		peer.Prepends = 0
	case "multihop":
		peer.Multihop = nil
	case "passive":
		peer.Passive = nil
	case "bfd":
		peer.BFD = nil
	case "shutdown", "disabled":
		peer.Disabled = nil
	case "filter-rpki":
		peer.FilterRPKI = nil
	case "filter-irr":
		peer.FilterIRR = nil
	case "filter-bogon-routes":
		peer.FilterBogonRoutes = nil
	case "filter-bogon-asns":
		peer.FilterBogonASNs = nil
	case "filter-transit-asns":
		peer.FilterTransitASNs = nil
	case "announce":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> announce <community>")
			fmt.Println("Specify the community to remove")
			return true
		}
		removeFromList(&peer.Announce, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' announce '%s' removed\n", peerName, args[1])
		return true
	case "dont-announce":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> dont-announce <cidr>")
			fmt.Println("Specify the prefix to remove")
			return true
		}
		removeFromList(&peer.DontAnnounce, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' dont-announce '%s' removed\n", peerName, args[1])
		return true
	case "only-announce":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> only-announce <cidr>")
			fmt.Println("Specify the prefix to remove")
			return true
		}
		removeFromList(&peer.OnlyAnnounce, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' only-announce '%s' removed\n", peerName, args[1])
		return true
	case "add-on-import":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> add-on-import <community>")
			fmt.Println("Specify the community to remove")
			return true
		}
		removeFromList(&peer.AddOnImport, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' add-on-import '%s' removed\n", peerName, args[1])
		return true
	case "add-on-export":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> add-on-export <community>")
			fmt.Println("Specify the community to remove")
			return true
		}
		removeFromList(&peer.AddOnExport, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' add-on-export '%s' removed\n", peerName, args[1])
		return true
	case "remove-communities":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> remove-communities <community>")
			fmt.Println("Specify the community to remove")
			return true
		}
		removeFromList(&peer.RemoveCommunities, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' remove-communities '%s' removed\n", peerName, args[1])
		return true
	case "import-limit4":
		peer.ImportLimit4 = 0
	case "import-limit6":
		peer.ImportLimit6 = 0
	case "import-limit-violation":
		peer.ImportLimitViolation = ""
	case "receive-limit4":
		peer.ReceiveLimit4 = 0
	case "receive-limit6":
		peer.ReceiveLimit6 = 0
	case "receive-limit-violation":
		peer.ReceiveLimitViolation = ""
	case "export-limit4":
		peer.ExportLimit4 = 0
	case "export-limit6":
		peer.ExportLimit6 = 0
	case "export-limit-violation":
		peer.ExportLimitViolation = ""
	case "auto-import-limits":
		peer.AutoImportLimits = nil
	case "template", "policy":
		peer.Template = ""
	case "as-set":
		peer.ASSet = ""
	case "as-set-members":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> as-set-members <asn>")
			fmt.Println("Specify the ASN to remove")
			return true
		}
		if asn, err := strconv.Atoi(args[1]); err == nil {
			removeFromIntList(&peer.ASSetMembers, asn)
		}
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' as-set-members '%s' removed\n", peerName, args[1])
		return true
	case "tags":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> tags <tag>")
			fmt.Println("Specify the tag to remove")
			return true
		}
		removeFromList(&peer.Tags, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' tag '%s' removed\n", peerName, args[1])
		return true
	case "prefixes":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> prefixes <cidr>")
			fmt.Println("Specify the prefix to remove")
			return true
		}
		removeFromList(&peer.Prefixes, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' prefix '%s' removed\n", peerName, args[1])
		return true
	case "dont-receive":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> dont-receive <cidr>")
			fmt.Println("Specify the prefix to remove")
			return true
		}
		removeFromList(&peer.DontReceive, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' dont-receive '%s' removed\n", peerName, args[1])
		return true
	case "only-receive":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> only-receive <cidr>")
			fmt.Println("Specify the prefix to remove")
			return true
		}
		removeFromList(&peer.OnlyReceive, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' only-receive '%s' removed\n", peerName, args[1])
		return true
	case "transit-lock":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> transit-lock <asn>")
			fmt.Println("Specify the ASN to remove")
			return true
		}
		removeFromList(&peer.TransitLock, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' transit-lock '%s' removed\n", peerName, args[1])
		return true
	case "prepend-path":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> prepend-path <asn>")
			fmt.Println("Specify the ASN to remove")
			return true
		}
		if asn, err := strconv.Atoi(args[1]); err == nil {
			removeFromIntList(&peer.PrependPath, asn)
		}
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' prepend-path '%s' removed\n", peerName, args[1])
		return true
	case "default-local-pref":
		peer.DefaultLocalPref = 0
	case "direct":
		peer.Direct = nil
	case "listen4":
		peer.Listen4 = ""
	case "listen6":
		peer.Listen6 = ""
	case "local-port":
		peer.LocalPort = 0
	case "neighbor-port":
		peer.NeighborPort = 0
	case "allow-local-as":
		peer.AllowLocalAS = nil
	case "remove-private-asns":
		peer.RemovePrivateASNs = nil
	case "prefer-older-routes":
		peer.PreferOlderRoutes = nil
	case "announce-default":
		peer.AnnounceDefault = nil
	case "announce-originated":
		peer.AnnounceOriginated = nil
	case "announce-all":
		peer.AnnounceAll = nil
	case "next-hop-self":
		peer.NextHopSelf = nil
	case "next-hop-self-ebgp":
		peer.NextHopSelfEBGP = nil
	case "next-hop-self-ibgp":
		peer.NextHopSelfIBGP = nil
	case "clear-path":
		peer.ClearPath = nil
	case "import-next-hop":
		peer.ImportNextHop = ""
	case "export-next-hop":
		peer.ExportNextHop = ""
	case "set-local-pref":
		peer.SetLocalPref = nil
	case "remove-all-communities":
		peer.RemoveAllCommunities = 0
	case "prefix-communities":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> prefix-communities <cidr>")
			fmt.Println("Specify the prefix key to remove")
			return true
		}
		if peer.PrefixCommunities != nil {
			delete(peer.PrefixCommunities, args[1])
		}
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' prefix-communities '%s' removed\n", peerName, args[1])
		return true
	case "interpret-communities":
		peer.InterpretCommunities = nil
	case "allow-blackhole-community":
		peer.AllowBlackholeCommunity = nil
	case "blackhole-in":
		peer.BlackholeIn = nil
	case "blackhole-out":
		peer.BlackholeOut = nil
	case "as-prefs":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> as-prefs <asn>")
			fmt.Println("Specify the ASN to remove")
			return true
		}
		if peer.ASPrefs != nil {
			if asn, err := strconv.Atoi(args[1]); err == nil {
				delete(peer.ASPrefs, asn)
			}
		}
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' as-prefs '%s' removed\n", peerName, args[1])
		return true
	case "community-prefs":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> community-prefs <community>")
			fmt.Println("Specify the community to remove")
			return true
		}
		if peer.CommunityPrefs != nil {
			delete(peer.CommunityPrefs, args[1])
		}
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' community-prefs '%s' removed\n", peerName, args[1])
		return true
	case "filter-as-set":
		peer.FilterASSet = nil
	case "filter-blocklist":
		peer.FilterBlocklist = nil
	case "filter-prefix-length":
		peer.FilterPrefixLength = nil
	case "filter-max-prefix":
		peer.FilterMaxPrefix = nil
	case "filter-never-via-route-servers":
		peer.FilterNeverViaRouteServers = nil
	case "filter-aspa":
		peer.FilterASPA = nil
	case "strict-rpki":
		peer.StrictRPKI = nil
	case "irr-accept-child-prefixes":
		peer.IRRAcceptChildPrefixes = nil
	case "auto-as-set":
		peer.AutoASSet = nil
	case "auto-as-set-members":
		peer.AutoASSetMembers = nil
	case "enforce-first-as":
		peer.EnforceFirstAS = nil
	case "enforce-peer-nexthop":
		peer.EnforcePeerNexthop = nil
	case "force-peer-nexthop":
		peer.ForcePeerNexthop = nil
	case "ttl-security":
		peer.TTLSecurity = nil
	case "rr-client":
		peer.RRClient = nil
	case "rs-client":
		peer.RSClient = nil
	case "confederation-member":
		peer.ConfederationMember = nil
	case "require-roles":
		peer.RequireRoles = nil
	case "add-path-tx":
		peer.AddPathTX = nil
	case "add-path-rx":
		peer.AddPathRX = nil
	case "honor-graceful-shutdown":
		peer.HonorGracefulShutdown = nil
	case "mp-unicast-46":
		peer.MPUnicast46 = nil
	case "advertise-hostname":
		peer.AdvertiseHostname = nil
	case "disable-after-error":
		peer.DisableAfterError = nil
	case "session-global":
		peer.SessionGlobal = ""
	case "pre-import-filter":
		peer.PreImportFilter = ""
	case "post-import-filter":
		peer.PostImportFilter = ""
	case "pre-import-accept":
		peer.PreImportAccept = ""
	case "pre-export":
		peer.PreExport = ""
	case "pre-export-final":
		peer.PreExportFinal = ""
	case "session":
		if len(args) < 2 {
			showDeletePeerSessionHelp("peer", peerName)
			return true
		}
		return handleDeletePeerSessionOption(peer, peerName, args[1:])
	case "route":
		if len(args) < 2 {
			showDeletePeerRouteHelp("peer", peerName)
			return true
		}
		return handleDeletePeerRouteOption(peer, peerName, args[1:])
	case "filter":
		if len(args) < 2 {
			showDeletePeerFilterHelp("peer", peerName)
			return true
		}
		return handleDeletePeerFilterOption(peer, peerName, args[1:])
	case "community":
		if len(args) < 2 {
			showDeletePeerCommunityHelp("peer", peerName)
			return true
		}
		return handleDeletePeerCommunityOption(peer, peerName, args[1:])
	case "limit":
		if len(args) < 2 {
			showDeletePeerLimitHelp()
			return true
		}
		return handleDeletePeerLimitOption(peer, peerName, args[1:])
	case "capability":
		if len(args) < 2 {
			showDeletePeerCapabilityHelp()
			return true
		}
		return handleDeletePeerCapabilityOption(peer, peerName, args[1:])
	case "security":
		if len(args) < 2 {
			showDeletePeerSecurityHelp()
			return true
		}
		return handleDeletePeerSecurityOption(peer, peerName, args[1:])
	case "role":
		if len(args) < 2 {
			showDeletePeerRoleHelp()
			return true
		}
		return handleDeletePeerRoleOption(peer, peerName, args[1:])
	case "hook":
		if len(args) < 2 {
			showDeletePeerHookHelp("peer", peerName)
			return true
		}
		return handleDeletePeerHookOption(peer, peerName, args[1:])
	default:
		fmt.Printf("unknown input `%s?'\n", option)
		return true
	}

	hasUnsavedChanges = true
	saveBGPState()
	fmt.Printf("BGP peer '%s' option '%s' deleted\n", peerName, option)
	return true
}

func handleDeletePeerSessionOption(peer *BGPPeer, peerName string, args []string) bool {
	switch args[0] {
	case "password":
		peer.Password = ""
	case "multihop":
		peer.Multihop = nil
	case "passive":
		peer.Passive = nil
	case "direct":
		peer.Direct = nil
	case "listen4":
		peer.Listen4 = ""
	case "listen6":
		peer.Listen6 = ""
	case "local-port":
		peer.LocalPort = 0
	case "neighbor-port":
		peer.NeighborPort = 0
	case "bfd":
		peer.BFD = nil
	case "session-global":
		peer.SessionGlobal = ""
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}
	hasUnsavedChanges = true
	saveBGPState()
	fmt.Printf("BGP peer '%s' session option '%s' deleted\n", peerName, args[0])
	return true
}

func handleDeletePeerRouteOption(peer *BGPPeer, peerName string, args []string) bool {
	switch args[0] {
	case "local-pref":
		peer.LocalPref = 0
	case "local-pref4":
		peer.LocalPref4 = 0
	case "local-pref6":
		peer.LocalPref6 = 0
	case "default-local-pref":
		peer.DefaultLocalPref = 0
	case "prepends":
		peer.Prepends = 0
	case "prepend-path":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> route prepend-path <asn>")
			fmt.Println("Specify the ASN to remove")
			return true
		}
		if asn, err := strconv.Atoi(args[1]); err == nil {
			removeFromIntList(&peer.PrependPath, asn)
		}
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' route prepend-path '%s' removed\n", peerName, args[1])
		return true
	case "clear-path":
		peer.ClearPath = nil
	case "transit-lock":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> route transit-lock <asn>")
			fmt.Println("Specify the ASN to remove")
			return true
		}
		removeFromList(&peer.TransitLock, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' route transit-lock '%s' removed\n", peerName, args[1])
		return true
	case "allow-local-as":
		peer.AllowLocalAS = nil
	case "remove-private-asns":
		peer.RemovePrivateASNs = nil
	case "prefer-older-routes":
		peer.PreferOlderRoutes = nil
	case "announce-default":
		peer.AnnounceDefault = nil
	case "announce-originated":
		peer.AnnounceOriginated = nil
	case "announce-all":
		peer.AnnounceAll = nil
	case "next-hop-self":
		peer.NextHopSelf = nil
	case "next-hop-self-ebgp":
		peer.NextHopSelfEBGP = nil
	case "next-hop-self-ibgp":
		peer.NextHopSelfIBGP = nil
	case "import-next-hop":
		peer.ImportNextHop = ""
	case "export-next-hop":
		peer.ExportNextHop = ""
	case "set-local-pref":
		peer.SetLocalPref = nil
	case "as-prefs":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> route as-prefs <asn>")
			fmt.Println("Specify the ASN to remove")
			return true
		}
		if peer.ASPrefs != nil {
			if asn, err := strconv.Atoi(args[1]); err == nil {
				delete(peer.ASPrefs, asn)
			}
		}
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' route as-prefs '%s' removed\n", peerName, args[1])
		return true
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}
	hasUnsavedChanges = true
	saveBGPState()
	fmt.Printf("BGP peer '%s' route option '%s' deleted\n", peerName, args[0])
	return true
}

func handleDeletePeerFilterOption(peer *BGPPeer, peerName string, args []string) bool {
	switch args[0] {
	case "filter-rpki":
		peer.FilterRPKI = nil
	case "filter-irr":
		peer.FilterIRR = nil
	case "filter-bogon-routes":
		peer.FilterBogonRoutes = nil
	case "filter-bogon-asns":
		peer.FilterBogonASNs = nil
	case "filter-transit-asns":
		peer.FilterTransitASNs = nil
	case "filter-as-set":
		peer.FilterASSet = nil
	case "filter-blocklist":
		peer.FilterBlocklist = nil
	case "filter-prefix-length":
		peer.FilterPrefixLength = nil
	case "filter-max-prefix":
		peer.FilterMaxPrefix = nil
	case "filter-never-via-route-servers":
		peer.FilterNeverViaRouteServers = nil
	case "filter-aspa":
		peer.FilterASPA = nil
	case "strict-rpki":
		peer.StrictRPKI = nil
	case "irr-accept-child-prefixes":
		peer.IRRAcceptChildPrefixes = nil
	case "dont-announce":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> filter dont-announce <cidr>")
			fmt.Println("Specify the prefix to remove")
			return true
		}
		removeFromList(&peer.DontAnnounce, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' filter dont-announce '%s' removed\n", peerName, args[1])
		return true
	case "only-announce":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> filter only-announce <cidr>")
			fmt.Println("Specify the prefix to remove")
			return true
		}
		removeFromList(&peer.OnlyAnnounce, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' filter only-announce '%s' removed\n", peerName, args[1])
		return true
	case "dont-receive":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> filter dont-receive <cidr>")
			fmt.Println("Specify the prefix to remove")
			return true
		}
		removeFromList(&peer.DontReceive, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' filter dont-receive '%s' removed\n", peerName, args[1])
		return true
	case "only-receive":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> filter only-receive <cidr>")
			fmt.Println("Specify the prefix to remove")
			return true
		}
		removeFromList(&peer.OnlyReceive, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' filter only-receive '%s' removed\n", peerName, args[1])
		return true
	case "prefixes":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> filter prefixes <cidr>")
			fmt.Println("Specify the prefix to remove")
			return true
		}
		removeFromList(&peer.Prefixes, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' filter prefixes '%s' removed\n", peerName, args[1])
		return true
	case "as-set":
		peer.ASSet = ""
	case "as-set-members":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> filter as-set-members <asn>")
			fmt.Println("Specify the ASN to remove")
			return true
		}
		if asn, err := strconv.Atoi(args[1]); err == nil {
			removeFromIntList(&peer.ASSetMembers, asn)
		}
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' filter as-set-members '%s' removed\n", peerName, args[1])
		return true
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}
	hasUnsavedChanges = true
	saveBGPState()
	fmt.Printf("BGP peer '%s' filter option '%s' deleted\n", peerName, args[0])
	return true
}

func handleDeletePeerCommunityOption(peer *BGPPeer, peerName string, args []string) bool {
	switch args[0] {
	case "add-on-import":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> community add-on-import <community>")
			fmt.Println("Specify the community to remove")
			return true
		}
		removeFromList(&peer.AddOnImport, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' community add-on-import '%s' removed\n", peerName, args[1])
		return true
	case "add-on-export":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> community add-on-export <community>")
			fmt.Println("Specify the community to remove")
			return true
		}
		removeFromList(&peer.AddOnExport, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' community add-on-export '%s' removed\n", peerName, args[1])
		return true
	case "announce":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> community announce <community>")
			fmt.Println("Specify the community to remove")
			return true
		}
		removeFromList(&peer.Announce, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' community announce '%s' removed\n", peerName, args[1])
		return true
	case "remove-communities":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> community remove-communities <community>")
			fmt.Println("Specify the community to remove")
			return true
		}
		removeFromList(&peer.RemoveCommunities, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' community remove-communities '%s' removed\n", peerName, args[1])
		return true
	case "remove-all-communities":
		peer.RemoveAllCommunities = 0
	case "prefix-communities":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> community prefix-communities <cidr>")
			fmt.Println("Specify the prefix key to remove")
			return true
		}
		if peer.PrefixCommunities != nil {
			delete(peer.PrefixCommunities, args[1])
		}
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' community prefix-communities '%s' removed\n", peerName, args[1])
		return true
	case "interpret-communities":
		peer.InterpretCommunities = nil
	case "allow-blackhole-community":
		peer.AllowBlackholeCommunity = nil
	case "blackhole-in":
		peer.BlackholeIn = nil
	case "blackhole-out":
		peer.BlackholeOut = nil
	case "community-prefs":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp peer <name> community community-prefs <community>")
			fmt.Println("Specify the community to remove")
			return true
		}
		if peer.CommunityPrefs != nil {
			delete(peer.CommunityPrefs, args[1])
		}
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP peer '%s' community community-prefs '%s' removed\n", peerName, args[1])
		return true
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}
	hasUnsavedChanges = true
	saveBGPState()
	fmt.Printf("BGP peer '%s' community option '%s' deleted\n", peerName, args[0])
	return true
}

func handleDeletePeerLimitOption(peer *BGPPeer, peerName string, args []string) bool {
	switch args[0] {
	case "import-limit4":
		peer.ImportLimit4 = 0
	case "import-limit6":
		peer.ImportLimit6 = 0
	case "import-limit-violation":
		peer.ImportLimitViolation = ""
	case "receive-limit4":
		peer.ReceiveLimit4 = 0
	case "receive-limit6":
		peer.ReceiveLimit6 = 0
	case "receive-limit-violation":
		peer.ReceiveLimitViolation = ""
	case "export-limit4":
		peer.ExportLimit4 = 0
	case "export-limit6":
		peer.ExportLimit6 = 0
	case "export-limit-violation":
		peer.ExportLimitViolation = ""
	case "auto-import-limits":
		peer.AutoImportLimits = nil
	case "auto-as-set":
		peer.AutoASSet = nil
	case "auto-as-set-members":
		peer.AutoASSetMembers = nil
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}
	hasUnsavedChanges = true
	saveBGPState()
	fmt.Printf("BGP peer '%s' limit option '%s' deleted\n", peerName, args[0])
	return true
}

func handleDeletePeerCapabilityOption(peer *BGPPeer, peerName string, args []string) bool {
	switch args[0] {
	case "add-path-tx":
		peer.AddPathTX = nil
	case "add-path-rx":
		peer.AddPathRX = nil
	case "honor-graceful-shutdown":
		peer.HonorGracefulShutdown = nil
	case "mp-unicast-46":
		peer.MPUnicast46 = nil
	case "advertise-hostname":
		peer.AdvertiseHostname = nil
	case "disable-after-error":
		peer.DisableAfterError = nil
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}
	hasUnsavedChanges = true
	saveBGPState()
	fmt.Printf("BGP peer '%s' capability option '%s' deleted\n", peerName, args[0])
	return true
}

func handleDeletePeerSecurityOption(peer *BGPPeer, peerName string, args []string) bool {
	switch args[0] {
	case "enforce-first-as":
		peer.EnforceFirstAS = nil
	case "enforce-peer-nexthop":
		peer.EnforcePeerNexthop = nil
	case "force-peer-nexthop":
		peer.ForcePeerNexthop = nil
	case "ttl-security":
		peer.TTLSecurity = nil
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}
	hasUnsavedChanges = true
	saveBGPState()
	fmt.Printf("BGP peer '%s' security option '%s' deleted\n", peerName, args[0])
	return true
}

func handleDeletePeerRoleOption(peer *BGPPeer, peerName string, args []string) bool {
	switch args[0] {
	case "route-reflector", "rr-client":
		peer.RRClient = nil
	case "route-server", "rs-client":
		peer.RSClient = nil
	case "confederation-member":
		peer.ConfederationMember = nil
	case "role":
		peer.Role = ""
	case "require-roles":
		peer.RequireRoles = nil
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}
	hasUnsavedChanges = true
	saveBGPState()
	fmt.Printf("BGP peer '%s' role option '%s' deleted\n", peerName, args[0])
	return true
}

func handleDeletePeerHookOption(peer *BGPPeer, peerName string, args []string) bool {
	switch args[0] {
	case "session-global":
		peer.SessionGlobal = ""
	case "pre-import-filter":
		peer.PreImportFilter = ""
	case "post-import-filter":
		peer.PostImportFilter = ""
	case "pre-import-accept":
		peer.PreImportAccept = ""
	case "pre-export":
		peer.PreExport = ""
	case "pre-export-final":
		peer.PreExportFinal = ""
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}
	hasUnsavedChanges = true
	saveBGPState()
	fmt.Printf("BGP peer '%s' hook option '%s' deleted\n", peerName, args[0])
	return true
}

func handleDeleteBGPPolicyOption(policyName string, args []string) bool {
	if len(args) == 0 {
		return true
	}

	policy := bgpConfig.Templates[policyName]
	option := args[0]

	switch option {
	case "local-pref":
		policy.LocalPref = 0
	case "prepends":
		policy.Prepends = 0
	case "multihop":
		policy.Multihop = nil
	case "passive":
		policy.Passive = nil
	case "bfd":
		policy.BFD = nil
	case "filter-rpki":
		policy.FilterRPKI = nil
	case "filter-irr":
		policy.FilterIRR = nil
	case "filter-bogon-routes":
		policy.FilterBogonRoutes = nil
	case "filter-bogon-asns":
		policy.FilterBogonASNs = nil
	case "filter-transit-asns":
		policy.FilterTransitASNs = nil
	case "announce":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> announce <community>")
			fmt.Println("Specify the community to remove")
			return true
		}
		removeFromList(&policy.Announce, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' announce '%s' removed\n", policyName, args[1])
		return true
	case "dont-announce":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> dont-announce <cidr>")
			fmt.Println("Specify the prefix to remove")
			return true
		}
		removeFromList(&policy.DontAnnounce, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' dont-announce '%s' removed\n", policyName, args[1])
		return true
	case "add-on-import":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> add-on-import <community>")
			fmt.Println("Specify the community to remove")
			return true
		}
		removeFromList(&policy.AddOnImport, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' add-on-import '%s' removed\n", policyName, args[1])
		return true
	case "add-on-export":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> add-on-export <community>")
			fmt.Println("Specify the community to remove")
			return true
		}
		removeFromList(&policy.AddOnExport, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' add-on-export '%s' removed\n", policyName, args[1])
		return true
	case "only-announce":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> only-announce <cidr>")
			fmt.Println("Specify the prefix to remove")
			return true
		}
		removeFromList(&policy.OnlyAnnounce, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' only-announce '%s' removed\n", policyName, args[1])
		return true
	case "dont-receive":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> dont-receive <cidr>")
			fmt.Println("Specify the prefix to remove")
			return true
		}
		removeFromList(&policy.DontReceive, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' dont-receive '%s' removed\n", policyName, args[1])
		return true
	case "only-receive":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> only-receive <cidr>")
			fmt.Println("Specify the prefix to remove")
			return true
		}
		removeFromList(&policy.OnlyReceive, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' only-receive '%s' removed\n", policyName, args[1])
		return true
	case "import-limit4":
		policy.ImportLimit4 = 0
	case "import-limit6":
		policy.ImportLimit6 = 0
	case "import-limit-violation":
		policy.ImportLimitViolation = ""
	case "receive-limit4":
		policy.ReceiveLimit4 = 0
	case "receive-limit6":
		policy.ReceiveLimit6 = 0
	case "receive-limit-violation":
		policy.ReceiveLimitViolation = ""
	case "export-limit4":
		policy.ExportLimit4 = 0
	case "export-limit6":
		policy.ExportLimit6 = 0
	case "export-limit-violation":
		policy.ExportLimitViolation = ""
	case "auto-import-limits":
		policy.AutoImportLimits = nil
	case "local-pref4":
		policy.LocalPref4 = 0
	case "local-pref6":
		policy.LocalPref6 = 0
	case "default-local-pref":
		policy.DefaultLocalPref = 0
	case "prepend-path":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> prepend-path <asn>")
			fmt.Println("Specify the ASN to remove")
			return true
		}
		if asn, err := strconv.Atoi(args[1]); err == nil {
			removeFromIntList(&policy.PrependPath, asn)
		}
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' prepend-path '%s' removed\n", policyName, args[1])
		return true
	case "clear-path":
		policy.ClearPath = nil
	case "transit-lock":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> transit-lock <asn>")
			fmt.Println("Specify the ASN to remove")
			return true
		}
		removeFromList(&policy.TransitLock, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' transit-lock '%s' removed\n", policyName, args[1])
		return true
	case "direct":
		policy.Direct = nil
	case "session-global":
		policy.SessionGlobal = ""
	case "allow-local-as":
		policy.AllowLocalAS = nil
	case "remove-private-asns":
		policy.RemovePrivateASNs = nil
	case "prefer-older-routes":
		policy.PreferOlderRoutes = nil
	case "announce-default":
		policy.AnnounceDefault = nil
	case "announce-originated":
		policy.AnnounceOriginated = nil
	case "announce-all":
		policy.AnnounceAll = nil
	case "next-hop-self":
		policy.NextHopSelf = nil
	case "next-hop-self-ebgp":
		policy.NextHopSelfEBGP = nil
	case "next-hop-self-ibgp":
		policy.NextHopSelfIBGP = nil
	case "import-next-hop":
		policy.ImportNextHop = ""
	case "export-next-hop":
		policy.ExportNextHop = ""
	case "set-local-pref":
		policy.SetLocalPref = nil
	case "remove-all-communities":
		policy.RemoveAllCommunities = 0
	case "remove-communities":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> remove-communities <community>")
			fmt.Println("Specify the community to remove")
			return true
		}
		removeFromList(&policy.RemoveCommunities, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' remove-communities '%s' removed\n", policyName, args[1])
		return true
	case "prefix-communities":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> prefix-communities <cidr>")
			fmt.Println("Specify the prefix key to remove")
			return true
		}
		if policy.PrefixCommunities != nil {
			delete(policy.PrefixCommunities, args[1])
		}
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' prefix-communities '%s' removed\n", policyName, args[1])
		return true
	case "interpret-communities":
		policy.InterpretCommunities = nil
	case "allow-blackhole-community":
		policy.AllowBlackholeCommunity = nil
	case "blackhole-in":
		policy.BlackholeIn = nil
	case "blackhole-out":
		policy.BlackholeOut = nil
	case "as-prefs":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> as-prefs <asn>")
			fmt.Println("Specify the ASN to remove")
			return true
		}
		if policy.ASPrefs != nil {
			if asn, err := strconv.Atoi(args[1]); err == nil {
				delete(policy.ASPrefs, asn)
			}
		}
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' as-prefs '%s' removed\n", policyName, args[1])
		return true
	case "community-prefs":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> community-prefs <community>")
			fmt.Println("Specify the community to remove")
			return true
		}
		if policy.CommunityPrefs != nil {
			delete(policy.CommunityPrefs, args[1])
		}
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' community-prefs '%s' removed\n", policyName, args[1])
		return true
	case "filter-as-set":
		policy.FilterASSet = nil
	case "filter-blocklist":
		policy.FilterBlocklist = nil
	case "filter-prefix-length":
		policy.FilterPrefixLength = nil
	case "filter-max-prefix":
		policy.FilterMaxPrefix = nil
	case "filter-never-via-route-servers":
		policy.FilterNeverViaRouteServers = nil
	case "filter-aspa":
		policy.FilterASPA = nil
	case "strict-rpki":
		policy.StrictRPKI = nil
	case "irr-accept-child-prefixes":
		policy.IRRAcceptChildPrefixes = nil
	case "auto-as-set":
		policy.AutoASSet = nil
	case "auto-as-set-members":
		policy.AutoASSetMembers = nil
	case "enforce-first-as":
		policy.EnforceFirstAS = nil
	case "enforce-peer-nexthop":
		policy.EnforcePeerNexthop = nil
	case "force-peer-nexthop":
		policy.ForcePeerNexthop = nil
	case "ttl-security":
		policy.TTLSecurity = nil
	case "rr-client":
		policy.RRClient = nil
	case "rs-client":
		policy.RSClient = nil
	case "confederation-member":
		policy.ConfederationMember = nil
	case "require-roles":
		policy.RequireRoles = nil
	case "add-path-tx":
		policy.AddPathTX = nil
	case "add-path-rx":
		policy.AddPathRX = nil
	case "honor-graceful-shutdown":
		policy.HonorGracefulShutdown = nil
	case "mp-unicast-46":
		policy.MPUnicast46 = nil
	case "advertise-hostname":
		policy.AdvertiseHostname = nil
	case "disable-after-error":
		policy.DisableAfterError = nil
	case "pre-import-filter":
		policy.PreImportFilter = ""
	case "post-import-filter":
		policy.PostImportFilter = ""
	case "pre-import-accept":
		policy.PreImportAccept = ""
	case "pre-export":
		policy.PreExport = ""
	case "pre-export-final":
		policy.PreExportFinal = ""
	case "route":
		if len(args) < 2 {
			showDeletePeerRouteHelp("policy", policyName)
			return true
		}
		return handleDeletePolicyRouteOption(policy, policyName, args[1:])
	case "filter":
		if len(args) < 2 {
			showDeletePeerFilterHelp("policy", policyName)
			return true
		}
		return handleDeletePolicyFilterOption(policy, policyName, args[1:])
	case "community":
		if len(args) < 2 {
			showDeletePeerCommunityHelp("policy", policyName)
			return true
		}
		return handleDeletePolicyCommunityOption(policy, policyName, args[1:])
	case "limit":
		if len(args) < 2 {
			showDeletePeerLimitHelp()
			return true
		}
		return handleDeletePolicyLimitOption(policy, policyName, args[1:])
	case "capability":
		if len(args) < 2 {
			showDeletePeerCapabilityHelp()
			return true
		}
		return handleDeletePolicyCapabilityOption(policy, policyName, args[1:])
	case "security":
		if len(args) < 2 {
			showDeletePeerSecurityHelp()
			return true
		}
		return handleDeletePolicySecurityOption(policy, policyName, args[1:])
	case "role":
		if len(args) < 2 {
			showDeletePeerRoleHelp()
			return true
		}
		return handleDeletePolicyRoleOption(policy, policyName, args[1:])
	case "hook":
		if len(args) < 2 {
			showDeletePeerHookHelp("policy", policyName)
			return true
		}
		return handleDeletePolicyHookOption(policy, policyName, args[1:])
	default:
		fmt.Printf("unknown input `%s?'\n", option)
		return true
	}

	hasUnsavedChanges = true
	saveBGPState()
	fmt.Printf("BGP policy '%s' option '%s' deleted\n", policyName, option)
	return true
}

func handleDeletePolicyRouteOption(policy *BGPPeer, policyName string, args []string) bool {
	switch args[0] {
	case "local-pref":
		policy.LocalPref = 0
	case "local-pref4":
		policy.LocalPref4 = 0
	case "local-pref6":
		policy.LocalPref6 = 0
	case "default-local-pref":
		policy.DefaultLocalPref = 0
	case "prepends":
		policy.Prepends = 0
	case "prepend-path":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> route prepend-path <asn>")
			fmt.Println("Specify the ASN to remove")
			return true
		}
		if asn, err := strconv.Atoi(args[1]); err == nil {
			removeFromIntList(&policy.PrependPath, asn)
		}
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' route prepend-path '%s' removed\n", policyName, args[1])
		return true
	case "clear-path":
		policy.ClearPath = nil
	case "transit-lock":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> route transit-lock <asn>")
			fmt.Println("Specify the ASN to remove")
			return true
		}
		removeFromList(&policy.TransitLock, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' route transit-lock '%s' removed\n", policyName, args[1])
		return true
	case "allow-local-as":
		policy.AllowLocalAS = nil
	case "remove-private-asns":
		policy.RemovePrivateASNs = nil
	case "prefer-older-routes":
		policy.PreferOlderRoutes = nil
	case "announce-default":
		policy.AnnounceDefault = nil
	case "announce-originated":
		policy.AnnounceOriginated = nil
	case "announce-all":
		policy.AnnounceAll = nil
	case "next-hop-self":
		policy.NextHopSelf = nil
	case "next-hop-self-ebgp":
		policy.NextHopSelfEBGP = nil
	case "next-hop-self-ibgp":
		policy.NextHopSelfIBGP = nil
	case "as-prefs":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> route as-prefs <asn>")
			fmt.Println("Specify the ASN to remove")
			return true
		}
		if policy.ASPrefs != nil {
			if asn, err := strconv.Atoi(args[1]); err == nil {
				delete(policy.ASPrefs, asn)
			}
		}
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' route as-prefs '%s' removed\n", policyName, args[1])
		return true
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}
	hasUnsavedChanges = true
	saveBGPState()
	fmt.Printf("BGP policy '%s' route option '%s' deleted\n", policyName, args[0])
	return true
}

func handleDeletePolicyFilterOption(policy *BGPPeer, policyName string, args []string) bool {
	switch args[0] {
	case "filter-rpki":
		policy.FilterRPKI = nil
	case "filter-irr":
		policy.FilterIRR = nil
	case "filter-bogon-routes":
		policy.FilterBogonRoutes = nil
	case "filter-bogon-asns":
		policy.FilterBogonASNs = nil
	case "filter-transit-asns":
		policy.FilterTransitASNs = nil
	case "filter-as-set":
		policy.FilterASSet = nil
	case "filter-blocklist":
		policy.FilterBlocklist = nil
	case "filter-prefix-length":
		policy.FilterPrefixLength = nil
	case "filter-max-prefix":
		policy.FilterMaxPrefix = nil
	case "filter-never-via-route-servers":
		policy.FilterNeverViaRouteServers = nil
	case "filter-aspa":
		policy.FilterASPA = nil
	case "strict-rpki":
		policy.StrictRPKI = nil
	case "irr-accept-child-prefixes":
		policy.IRRAcceptChildPrefixes = nil
	case "dont-announce":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> filter dont-announce <cidr>")
			fmt.Println("Specify the prefix to remove")
			return true
		}
		removeFromList(&policy.DontAnnounce, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' filter dont-announce '%s' removed\n", policyName, args[1])
		return true
	case "only-announce":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> filter only-announce <cidr>")
			fmt.Println("Specify the prefix to remove")
			return true
		}
		removeFromList(&policy.OnlyAnnounce, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' filter only-announce '%s' removed\n", policyName, args[1])
		return true
	case "dont-receive":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> filter dont-receive <cidr>")
			fmt.Println("Specify the prefix to remove")
			return true
		}
		removeFromList(&policy.DontReceive, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' filter dont-receive '%s' removed\n", policyName, args[1])
		return true
	case "only-receive":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> filter only-receive <cidr>")
			fmt.Println("Specify the prefix to remove")
			return true
		}
		removeFromList(&policy.OnlyReceive, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' filter only-receive '%s' removed\n", policyName, args[1])
		return true
	case "prefixes":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> filter prefixes <cidr>")
			fmt.Println("Specify the prefix to remove")
			return true
		}
		removeFromList(&policy.Prefixes, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' filter prefixes '%s' removed\n", policyName, args[1])
		return true
	case "as-set":
		policy.ASSet = ""
	case "as-set-members":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> filter as-set-members <asn>")
			fmt.Println("Specify the ASN to remove")
			return true
		} else {
			if asn, err := strconv.Atoi(args[1]); err == nil {
				removeFromIntList(&policy.ASSetMembers, asn)
			}
		}
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' filter as-set-members '%s' removed\n", policyName, args[1])
		return true
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}
	hasUnsavedChanges = true
	saveBGPState()
	fmt.Printf("BGP policy '%s' filter option '%s' deleted\n", policyName, args[0])
	return true
}

func handleDeletePolicyCommunityOption(policy *BGPPeer, policyName string, args []string) bool {
	switch args[0] {
	case "add-on-import":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> community add-on-import <community>")
			fmt.Println("Specify the community to remove")
			return true
		}
		removeFromList(&policy.AddOnImport, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' community add-on-import '%s' removed\n", policyName, args[1])
		return true
	case "add-on-export":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> community add-on-export <community>")
			fmt.Println("Specify the community to remove")
			return true
		}
		removeFromList(&policy.AddOnExport, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' community add-on-export '%s' removed\n", policyName, args[1])
		return true
	case "announce":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> community announce <community>")
			fmt.Println("Specify the community to remove")
			return true
		}
		removeFromList(&policy.Announce, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' community announce '%s' removed\n", policyName, args[1])
		return true
	case "remove-communities":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> community remove-communities <community>")
			fmt.Println("Specify the community to remove")
			return true
		}
		removeFromList(&policy.RemoveCommunities, args[1])
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' community remove-communities '%s' removed\n", policyName, args[1])
		return true
	case "remove-all-communities":
		policy.RemoveAllCommunities = 0
	case "prefix-communities":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> community prefix-communities <cidr>")
			fmt.Println("Specify the prefix key to remove")
			return true
		}
		if policy.PrefixCommunities != nil {
			delete(policy.PrefixCommunities, args[1])
		}
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' community prefix-communities '%s' removed\n", policyName, args[1])
		return true
	case "interpret-communities":
		policy.InterpretCommunities = nil
	case "allow-blackhole-community":
		policy.AllowBlackholeCommunity = nil
	case "blackhole-in":
		policy.BlackholeIn = nil
	case "blackhole-out":
		policy.BlackholeOut = nil
	case "community-prefs":
		if len(args) < 2 {
			fmt.Println("Usage: delete bgp policy <name> community community-prefs <community>")
			fmt.Println("Specify the community to remove")
			return true
		}
		if policy.CommunityPrefs != nil {
			delete(policy.CommunityPrefs, args[1])
		}
		hasUnsavedChanges = true
		saveBGPState()
		fmt.Printf("BGP policy '%s' community community-prefs '%s' removed\n", policyName, args[1])
		return true
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}
	hasUnsavedChanges = true
	saveBGPState()
	fmt.Printf("BGP policy '%s' community option '%s' deleted\n", policyName, args[0])
	return true
}

func handleDeletePolicyLimitOption(policy *BGPPeer, policyName string, args []string) bool {
	switch args[0] {
	case "import-limit4":
		policy.ImportLimit4 = 0
	case "import-limit6":
		policy.ImportLimit6 = 0
	case "import-limit-violation":
		policy.ImportLimitViolation = ""
	case "receive-limit4":
		policy.ReceiveLimit4 = 0
	case "receive-limit6":
		policy.ReceiveLimit6 = 0
	case "receive-limit-violation":
		policy.ReceiveLimitViolation = ""
	case "export-limit4":
		policy.ExportLimit4 = 0
	case "export-limit6":
		policy.ExportLimit6 = 0
	case "export-limit-violation":
		policy.ExportLimitViolation = ""
	case "auto-import-limits":
		policy.AutoImportLimits = nil
	case "auto-as-set":
		policy.AutoASSet = nil
	case "auto-as-set-members":
		policy.AutoASSetMembers = nil
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}
	hasUnsavedChanges = true
	saveBGPState()
	fmt.Printf("BGP policy '%s' limit option '%s' deleted\n", policyName, args[0])
	return true
}

func handleDeletePolicyCapabilityOption(policy *BGPPeer, policyName string, args []string) bool {
	switch args[0] {
	case "add-path-tx":
		policy.AddPathTX = nil
	case "add-path-rx":
		policy.AddPathRX = nil
	case "honor-graceful-shutdown":
		policy.HonorGracefulShutdown = nil
	case "mp-unicast-46":
		policy.MPUnicast46 = nil
	case "advertise-hostname":
		policy.AdvertiseHostname = nil
	case "disable-after-error":
		policy.DisableAfterError = nil
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}
	hasUnsavedChanges = true
	saveBGPState()
	fmt.Printf("BGP policy '%s' capability option '%s' deleted\n", policyName, args[0])
	return true
}

func handleDeletePolicySecurityOption(policy *BGPPeer, policyName string, args []string) bool {
	switch args[0] {
	case "enforce-first-as":
		policy.EnforceFirstAS = nil
	case "enforce-peer-nexthop":
		policy.EnforcePeerNexthop = nil
	case "force-peer-nexthop":
		policy.ForcePeerNexthop = nil
	case "ttl-security":
		policy.TTLSecurity = nil
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}
	hasUnsavedChanges = true
	saveBGPState()
	fmt.Printf("BGP policy '%s' security option '%s' deleted\n", policyName, args[0])
	return true
}

func handleDeletePolicyRoleOption(policy *BGPPeer, policyName string, args []string) bool {
	switch args[0] {
	case "route-reflector", "rr-client":
		policy.RRClient = nil
	case "route-server", "rs-client":
		policy.RSClient = nil
	case "confederation-member":
		policy.ConfederationMember = nil
	case "role":
		policy.Role = ""
	case "require-roles":
		policy.RequireRoles = nil
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}
	hasUnsavedChanges = true
	saveBGPState()
	fmt.Printf("BGP policy '%s' role option '%s' deleted\n", policyName, args[0])
	return true
}

func handleDeletePolicyHookOption(policy *BGPPeer, policyName string, args []string) bool {
	switch args[0] {
	case "session-global":
		policy.SessionGlobal = ""
	case "pre-import-filter":
		policy.PreImportFilter = ""
	case "post-import-filter":
		policy.PostImportFilter = ""
	case "pre-import-accept":
		policy.PreImportAccept = ""
	case "pre-export":
		policy.PreExport = ""
	case "pre-export-final":
		policy.PreExportFinal = ""
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}
	hasUnsavedChanges = true
	saveBGPState()
	fmt.Printf("BGP policy '%s' hook option '%s' deleted\n", policyName, args[0])
	return true
}

func handleDeleteBGPSystem(args []string) bool {
	if len(args) == 0 {
		return true
	}

	switch args[0] {
	case "kernel":
		if len(args) == 1 {
			fmt.Println("Usage: delete bgp system kernel <option> [value]")
			fmt.Println("Options: learn, export, table, scan-time, reject-connected, accept4, accept6, reject4, reject6, statics, srd-communities")
			return true
		} else if bgpConfig.Global.Kernel != nil {
			switch args[1] {
			case "learn":
				bgpConfig.Global.Kernel.Learn = nil
				fmt.Printf("BGP kernel option '%s' deleted\n", args[1])
			case "export":
				bgpConfig.Global.Kernel.Export = nil
				fmt.Printf("BGP kernel option '%s' deleted\n", args[1])
			case "table":
				bgpConfig.Global.Kernel.Table = 0
				fmt.Printf("BGP kernel option '%s' deleted\n", args[1])
			case "scan-time":
				bgpConfig.Global.Kernel.ScanTime = 0
				fmt.Printf("BGP kernel option '%s' deleted\n", args[1])
			case "reject-connected":
				bgpConfig.Global.Kernel.RejectConnected = nil
				fmt.Printf("BGP kernel option '%s' deleted\n", args[1])
			case "accept4":
				if len(args) < 3 {
					bgpConfig.Global.Kernel.Accept4 = nil
					fmt.Printf("BGP kernel accept4 cleared\n")
				} else {
					removeFromList(&bgpConfig.Global.Kernel.Accept4, args[2])
					fmt.Printf("BGP kernel accept4 '%s' removed\n", args[2])
				}
			case "accept6":
				if len(args) < 3 {
					bgpConfig.Global.Kernel.Accept6 = nil
					fmt.Printf("BGP kernel accept6 cleared\n")
				} else {
					removeFromList(&bgpConfig.Global.Kernel.Accept6, args[2])
					fmt.Printf("BGP kernel accept6 '%s' removed\n", args[2])
				}
			case "reject4":
				if len(args) < 3 {
					bgpConfig.Global.Kernel.Reject4 = nil
					fmt.Printf("BGP kernel reject4 cleared\n")
				} else {
					removeFromList(&bgpConfig.Global.Kernel.Reject4, args[2])
					fmt.Printf("BGP kernel reject4 '%s' removed\n", args[2])
				}
			case "reject6":
				if len(args) < 3 {
					bgpConfig.Global.Kernel.Reject6 = nil
					fmt.Printf("BGP kernel reject6 cleared\n")
				} else {
					removeFromList(&bgpConfig.Global.Kernel.Reject6, args[2])
					fmt.Printf("BGP kernel reject6 '%s' removed\n", args[2])
				}
			case "statics":
				if len(args) < 3 {
					bgpConfig.Global.Kernel.Statics = nil
					fmt.Printf("BGP kernel statics cleared\n")
				} else {
					if bgpConfig.Global.Kernel.Statics != nil {
						delete(bgpConfig.Global.Kernel.Statics, args[2])
					}
					fmt.Printf("BGP kernel statics '%s' removed\n", args[2])
				}
			case "srd-communities":
				if len(args) < 3 {
					bgpConfig.Global.Kernel.SRDCommunities = nil
					fmt.Printf("BGP kernel srd-communities cleared\n")
				} else {
					removeFromList(&bgpConfig.Global.Kernel.SRDCommunities, args[2])
					fmt.Printf("BGP kernel srd-communities '%s' removed\n", args[2])
				}
			default:
				fmt.Printf("unknown input `%s?'\n", args[1])
				return true
			}
		} else {
			fmt.Println("No kernel config to delete")
			return true
		}
	case "optimizer":
		if len(args) == 1 {
			fmt.Println("Usage: delete bgp system optimizer <option> [value]")
			fmt.Println("Options: targets, latency-threshold, packet-loss-threshold, modifier, probe-count, probe-timeout, probe-interval, cache-size, probe-udp, exit-on-cache-full")
			return true
		} else if bgpConfig.Global.Optimizer != nil {
			switch args[1] {
			case "targets":
				if len(args) < 3 {
					bgpConfig.Global.Optimizer.Targets = nil
					fmt.Printf("BGP optimizer targets cleared\n")
				} else {
					removeFromList(&bgpConfig.Global.Optimizer.Targets, args[2])
					fmt.Printf("BGP optimizer target '%s' removed\n", args[2])
				}
			case "latency-threshold":
				bgpConfig.Global.Optimizer.LatencyThreshold = 0
			case "packet-loss-threshold":
				bgpConfig.Global.Optimizer.PacketLossThreshold = 0
			case "modifier":
				bgpConfig.Global.Optimizer.Modifier = 0
			case "probe-count":
				bgpConfig.Global.Optimizer.ProbeCount = 0
			case "probe-timeout":
				bgpConfig.Global.Optimizer.ProbeTimeout = 0
			case "probe-interval":
				bgpConfig.Global.Optimizer.ProbeInterval = 0
			case "cache-size":
				bgpConfig.Global.Optimizer.CacheSize = 0
			case "probe-udp":
				bgpConfig.Global.Optimizer.ProbeUDP = nil
			case "exit-on-cache-full":
				bgpConfig.Global.Optimizer.ExitOnCacheFull = nil
			default:
				fmt.Printf("unknown input `%s?'\n", args[1])
				return true
			}
			fmt.Printf("BGP optimizer option '%s' deleted\n", args[1])
		} else {
			fmt.Println("No optimizer config to delete")
			return true
		}
	case "mrt":
		if len(args) == 1 {
			fmt.Println("Usage: delete bgp system mrt <name> [option]")
			fmt.Println("Options: file, interval, table (or just name to delete entire MRT config)")
			return true
		}
		if bgpConfig.Global.MRT == nil {
			fmt.Println("No MRT config to delete")
			return true
		}
		mrtName := args[1]
		if len(args) == 2 {
			delete(bgpConfig.Global.MRT, mrtName)
			fmt.Printf("BGP MRT '%s' deleted\n", mrtName)
		} else if mrt, ok := bgpConfig.Global.MRT[mrtName]; ok && mrt != nil {
			switch args[2] {
			case "file":
				mrt.File = ""
			case "interval":
				mrt.Interval = 0
			case "table":
				mrt.Table = ""
			default:
				fmt.Printf("unknown input `%s?'\n", args[2])
				return true
			}
			fmt.Printf("BGP MRT '%s' option '%s' deleted\n", mrtName, args[2])
		} else {
			fmt.Printf("MRT config '%s' not found\n", mrtName)
			return true
		}
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return true
	}

	hasUnsavedChanges = true
	saveBGPState()
	return true
}

func addToUniqueList(list *[]string, value string) {
	for _, v := range *list {
		if v == value {
			return
		}
	}
	*list = append(*list, value)
}

func addToUniqueIntList(list *[]int, value int) {
	for _, v := range *list {
		if v == value {
			return
		}
	}
	*list = append(*list, value)
}

func removeFromList(list *[]string, value string) {
	newList := make([]string, 0)
	for _, v := range *list {
		if v != value {
			newList = append(newList, v)
		}
	}
	*list = newList
}

func removeFromIntList(list *[]int, value int) {
	newList := make([]int, 0)
	for _, v := range *list {
		if v != value {
			newList = append(newList, v)
		}
	}
	*list = newList
}

func getBGPConfigCommands() []string {
	if bgpConfig == nil {
		loadBGPState()
	}

	if bgpConfig == nil || !isBGPConfigured() {
		return nil
	}

	var commands []string

	g := bgpConfig.Global
	if g.ASN > 0 {
		commands = append(commands, fmt.Sprintf("set bgp asn %d", g.ASN))
	}
	if g.RouterID != "" {
		commands = append(commands, fmt.Sprintf("set bgp router-id %s", g.RouterID))
	}
	for _, p := range g.Prefixes {
		commands = append(commands, fmt.Sprintf("set bgp prefixes %s", p))
	}
	for _, c := range g.LocalCommunities {
		commands = append(commands, fmt.Sprintf("set bgp local-communities %s", c))
	}
	for _, c := range g.OriginCommunities {
		commands = append(commands, fmt.Sprintf("set bgp origin-communities %s", c))
	}
	for cidr, comms := range g.PrefixCommunities {
		for _, comm := range comms {
			commands = append(commands, fmt.Sprintf("set bgp prefix-communities %s %s", cidr, comm))
		}
	}
	for origin, providers := range g.AuthorizedProviders {
		for _, provider := range providers {
			commands = append(commands, fmt.Sprintf("set bgp authorized-providers %s %d", origin, provider))
		}
	}
	for _, b := range g.Blocklist {
		commands = append(commands, fmt.Sprintf("set bgp blocklist %s", b))
	}
	for _, b := range g.BlocklistURLs {
		commands = append(commands, fmt.Sprintf("set bgp blocklist-urls %s", b))
	}
	for _, b := range g.BlocklistFiles {
		commands = append(commands, fmt.Sprintf("set bgp blocklist-files %s", b))
	}
	for _, b := range g.BogonASNs {
		commands = append(commands, fmt.Sprintf("set bgp bogon-asns %s", b))
	}
	for _, t := range g.TransitASNs {
		commands = append(commands, fmt.Sprintf("set bgp transit-asns %d", t))
	}
	if g.RTRServer != "" {
		commands = append(commands, fmt.Sprintf("set bgp rtr-server %s", g.RTRServer))
	}
	if g.IRRServer != "" {
		commands = append(commands, fmt.Sprintf("set bgp irr-server %s", g.IRRServer))
	}
	if g.IRRQueryTimeout > 0 {
		commands = append(commands, fmt.Sprintf("set bgp irr-query-timeout %d", g.IRRQueryTimeout))
	}
	if g.BGPQArgs != "" {
		commands = append(commands, fmt.Sprintf("set bgp bgpq-args \"%s\"", g.BGPQArgs))
	}
	if g.PeeringDBAPIKey != "" {
		commands = append(commands, fmt.Sprintf("set bgp peeringdb-api-key \"%s\"", g.PeeringDBAPIKey))
	}
	if g.PeeringDBURL != "" {
		commands = append(commands, fmt.Sprintf("set bgp peeringdb-url %s", g.PeeringDBURL))
	}
	if g.PeeringDBQueryTimeout > 0 {
		commands = append(commands, fmt.Sprintf("set bgp peeringdb-query-timeout %d", g.PeeringDBQueryTimeout))
	}
	if g.PeeringDBCache != nil {
		if *g.PeeringDBCache {
			commands = append(commands, "set bgp peeringdb-cache")
		} else {
			commands = append(commands, "set bgp peeringdb-cache disable")
		}
	}
	if g.AcceptDefault != nil {
		if *g.AcceptDefault {
			commands = append(commands, "set bgp accept-default")
		} else {
			commands = append(commands, "set bgp accept-default disable")
		}
	}
	if g.DefaultRoute != nil {
		if *g.DefaultRoute {
			commands = append(commands, "set bgp default-route")
		} else {
			commands = append(commands, "set bgp default-route disable")
		}
	}
	if g.MergePaths != nil {
		if *g.MergePaths {
			commands = append(commands, "set bgp merge-paths")
		} else {
			commands = append(commands, "set bgp merge-paths disable")
		}
	}
	if g.KeepFiltered != nil {
		if *g.KeepFiltered {
			commands = append(commands, "set bgp keep-filtered")
		} else {
			commands = append(commands, "set bgp keep-filtered disable")
		}
	}
	if g.RPKIEnable != nil {
		if *g.RPKIEnable {
			commands = append(commands, "set bgp rpki-enable")
		} else {
			commands = append(commands, "set bgp rpki-enable disable")
		}
	}
	if g.BlackholeBogonASNs != nil {
		if *g.BlackholeBogonASNs {
			commands = append(commands, "set bgp blackhole-bogon-asns")
		} else {
			commands = append(commands, "set bgp blackhole-bogon-asns disable")
		}
	}
	if g.NoAnnounce != nil {
		if *g.NoAnnounce {
			commands = append(commands, "set bgp no-announce")
		} else {
			commands = append(commands, "set bgp no-announce disable")
		}
	}
	if g.NoAccept != nil {
		if *g.NoAccept {
			commands = append(commands, "set bgp no-accept")
		} else {
			commands = append(commands, "set bgp no-accept disable")
		}
	}
	if g.Stun != nil {
		if *g.Stun {
			commands = append(commands, "set bgp stun")
		} else {
			commands = append(commands, "set bgp stun disable")
		}
	}
	if g.Source4 != "" {
		commands = append(commands, fmt.Sprintf("set bgp source4 %s", g.Source4))
	}
	if g.Source6 != "" {
		commands = append(commands, fmt.Sprintf("set bgp source6 %s", g.Source6))
	}
	if g.Confederation > 0 {
		commands = append(commands, fmt.Sprintf("set bgp confederation %d", g.Confederation))
	}
	if g.GlobalConfig != "" {
		commands = append(commands, fmt.Sprintf("set bgp raw-config \"%s\"", g.GlobalConfig))
	}
	for _, b := range g.Bogons4 {
		commands = append(commands, fmt.Sprintf("set bgp bogons4 %s", b))
	}
	for _, b := range g.Bogons6 {
		commands = append(commands, fmt.Sprintf("set bgp bogons6 %s", b))
	}

	if g.Kernel != nil {
		commands = append(commands, getKernelCommands(g.Kernel)...)
	}

	if g.Optimizer != nil {
		commands = append(commands, getOptimizerCommands(g.Optimizer)...)
	}

	return commands
}

func getKernelCommands(k *BGPKernel) []string {
	var commands []string
	if k.Learn != nil {
		if *k.Learn {
			commands = append(commands, "set bgp system kernel learn")
		} else {
			commands = append(commands, "set bgp system kernel learn disable")
		}
	}
	if k.Export != nil {
		if *k.Export {
			commands = append(commands, "set bgp system kernel export")
		} else {
			commands = append(commands, "set bgp system kernel export disable")
		}
	}
	if k.Table > 0 {
		commands = append(commands, fmt.Sprintf("set bgp system kernel table %d", k.Table))
	}
	if k.ScanTime > 0 {
		commands = append(commands, fmt.Sprintf("set bgp system kernel scan-time %d", k.ScanTime))
	}
	if k.RejectConnected != nil {
		if *k.RejectConnected {
			commands = append(commands, "set bgp system kernel reject-connected")
		} else {
			commands = append(commands, "set bgp system kernel reject-connected disable")
		}
	}
	for _, a := range k.Accept4 {
		commands = append(commands, fmt.Sprintf("set bgp system kernel accept4 %s", a))
	}
	for _, a := range k.Accept6 {
		commands = append(commands, fmt.Sprintf("set bgp system kernel accept6 %s", a))
	}
	for _, r := range k.Reject4 {
		commands = append(commands, fmt.Sprintf("set bgp system kernel reject4 %s", r))
	}
	for _, r := range k.Reject6 {
		commands = append(commands, fmt.Sprintf("set bgp system kernel reject6 %s", r))
	}
	for net, gw := range k.Statics {
		commands = append(commands, fmt.Sprintf("set bgp system kernel statics %s %s", net, gw))
	}
	for _, s := range k.SRDCommunities {
		commands = append(commands, fmt.Sprintf("set bgp system kernel srd-communities %s", s))
	}
	return commands
}

func getOptimizerCommands(o *BGPOptimizer) []string {
	var commands []string
	for _, t := range o.Targets {
		commands = append(commands, fmt.Sprintf("set bgp system optimizer targets %s", t))
	}
	if o.LatencyThreshold > 0 {
		commands = append(commands, fmt.Sprintf("set bgp system optimizer latency-threshold %d", o.LatencyThreshold))
	}
	if o.PacketLossThreshold > 0 {
		commands = append(commands, fmt.Sprintf("set bgp system optimizer packet-loss-threshold %.2f", o.PacketLossThreshold))
	}
	if o.Modifier > 0 {
		commands = append(commands, fmt.Sprintf("set bgp system optimizer modifier %d", o.Modifier))
	}
	if o.ProbeCount > 0 {
		commands = append(commands, fmt.Sprintf("set bgp system optimizer probe-count %d", o.ProbeCount))
	}
	if o.ProbeTimeout > 0 {
		commands = append(commands, fmt.Sprintf("set bgp system optimizer probe-timeout %d", o.ProbeTimeout))
	}
	if o.ProbeInterval > 0 {
		commands = append(commands, fmt.Sprintf("set bgp system optimizer probe-interval %d", o.ProbeInterval))
	}
	if o.CacheSize > 0 {
		commands = append(commands, fmt.Sprintf("set bgp system optimizer cache-size %d", o.CacheSize))
	}
	if o.ProbeUDP != nil {
		if *o.ProbeUDP {
			commands = append(commands, "set bgp system optimizer probe-udp")
		} else {
			commands = append(commands, "set bgp system optimizer probe-udp disable")
		}
	}
	if o.ExitOnCacheFull != nil {
		if *o.ExitOnCacheFull {
			commands = append(commands, "set bgp system optimizer exit-on-cache-full")
		} else {
			commands = append(commands, "set bgp system optimizer exit-on-cache-full disable")
		}
	}
	return commands
}

func getPolicyCommands(name string, peer *BGPPeer) []string {
	return getPeerOrPolicyCommands("policy", name, peer)
}

func getPeerCommands(name string, peer *BGPPeer) []string {
	var commands []string

	if peer.Template != "" {
		commands = append(commands, fmt.Sprintf("set bgp peer %s policy %s", name, peer.Template))
	}
	if peer.ASN > 0 {
		commands = append(commands, fmt.Sprintf("set bgp peer %s remote-as %d", name, peer.ASN))
	}
	for _, n := range peer.Neighbors {
		commands = append(commands, fmt.Sprintf("set bgp peer %s neighbor %s", name, n))
	}
	if peer.Description != "" {
		commands = append(commands, fmt.Sprintf("set bgp peer %s description \"%s\"", name, peer.Description))
	}
	for _, t := range peer.Tags {
		commands = append(commands, fmt.Sprintf("set bgp peer %s tags %s", name, t))
	}
	if peer.Disabled != nil && *peer.Disabled {
		commands = append(commands, fmt.Sprintf("set bgp peer %s shutdown", name))
	}

	commands = append(commands, getPeerOrPolicyCommands("peer", name, peer)...)

	return commands
}

func getPeerOrPolicyCommands(ptype, name string, peer *BGPPeer) []string {
	var commands []string
	prefix := fmt.Sprintf("set bgp %s %s", ptype, name)

	if peer.Password != "" {
		commands = append(commands, fmt.Sprintf("%s session password \"%s\"", prefix, peer.Password))
	}
	if peer.Multihop != nil {
		if *peer.Multihop {
			commands = append(commands, fmt.Sprintf("%s session multihop", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s session multihop disable", prefix))
		}
	}
	if peer.Passive != nil {
		if *peer.Passive {
			commands = append(commands, fmt.Sprintf("%s session passive", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s session passive disable", prefix))
		}
	}
	if peer.Direct != nil {
		if *peer.Direct {
			commands = append(commands, fmt.Sprintf("%s session direct", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s session direct disable", prefix))
		}
	}
	if peer.Listen4 != "" {
		commands = append(commands, fmt.Sprintf("%s session listen4 %s", prefix, peer.Listen4))
	}
	if peer.Listen6 != "" {
		commands = append(commands, fmt.Sprintf("%s session listen6 %s", prefix, peer.Listen6))
	}
	if peer.LocalPort > 0 && peer.LocalPort != 179 {
		commands = append(commands, fmt.Sprintf("%s session local-port %d", prefix, peer.LocalPort))
	}
	if peer.NeighborPort > 0 && peer.NeighborPort != 179 {
		commands = append(commands, fmt.Sprintf("%s session neighbor-port %d", prefix, peer.NeighborPort))
	}
	if peer.BFD != nil {
		if *peer.BFD {
			commands = append(commands, fmt.Sprintf("%s session bfd", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s session bfd disable", prefix))
		}
	}

	if peer.LocalPref > 0 {
		commands = append(commands, fmt.Sprintf("%s route local-pref %d", prefix, peer.LocalPref))
	}
	if peer.LocalPref4 > 0 {
		commands = append(commands, fmt.Sprintf("%s route local-pref4 %d", prefix, peer.LocalPref4))
	}
	if peer.LocalPref6 > 0 {
		commands = append(commands, fmt.Sprintf("%s route local-pref6 %d", prefix, peer.LocalPref6))
	}
	if peer.DefaultLocalPref > 0 {
		commands = append(commands, fmt.Sprintf("%s route default-local-pref %d", prefix, peer.DefaultLocalPref))
	}
	if peer.AllowLocalAS != nil {
		if *peer.AllowLocalAS {
			commands = append(commands, fmt.Sprintf("%s route allow-local-as", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s route allow-local-as disable", prefix))
		}
	}
	if peer.RemovePrivateASNs != nil {
		if *peer.RemovePrivateASNs {
			commands = append(commands, fmt.Sprintf("%s route remove-private-asns", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s route remove-private-asns disable", prefix))
		}
	}
	if peer.PreferOlderRoutes != nil {
		if *peer.PreferOlderRoutes {
			commands = append(commands, fmt.Sprintf("%s route prefer-older-routes", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s route prefer-older-routes disable", prefix))
		}
	}
	if peer.AnnounceDefault != nil {
		if *peer.AnnounceDefault {
			commands = append(commands, fmt.Sprintf("%s route announce-default", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s route announce-default disable", prefix))
		}
	}
	if peer.AnnounceOriginated != nil {
		if *peer.AnnounceOriginated {
			commands = append(commands, fmt.Sprintf("%s route announce-originated", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s route announce-originated disable", prefix))
		}
	}
	if peer.AnnounceAll != nil {
		if *peer.AnnounceAll {
			commands = append(commands, fmt.Sprintf("%s route announce-all", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s route announce-all disable", prefix))
		}
	}
	if peer.NextHopSelf != nil {
		if *peer.NextHopSelf {
			commands = append(commands, fmt.Sprintf("%s route next-hop-self", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s route next-hop-self disable", prefix))
		}
	}
	if peer.NextHopSelfEBGP != nil {
		if *peer.NextHopSelfEBGP {
			commands = append(commands, fmt.Sprintf("%s route next-hop-self-ebgp", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s route next-hop-self-ebgp disable", prefix))
		}
	}
	if peer.NextHopSelfIBGP != nil {
		if *peer.NextHopSelfIBGP {
			commands = append(commands, fmt.Sprintf("%s route next-hop-self-ibgp", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s route next-hop-self-ibgp disable", prefix))
		}
	}
	if peer.Prepends > 0 {
		commands = append(commands, fmt.Sprintf("%s route prepends %d", prefix, peer.Prepends))
	}
	for _, pp := range peer.PrependPath {
		commands = append(commands, fmt.Sprintf("%s route prepend-path %d", prefix, pp))
	}
	if peer.ClearPath != nil {
		if *peer.ClearPath {
			commands = append(commands, fmt.Sprintf("%s route clear-path", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s route clear-path disable", prefix))
		}
	}
	for _, tl := range peer.TransitLock {
		commands = append(commands, fmt.Sprintf("%s route transit-lock %s", prefix, tl))
	}
	if peer.ImportNextHop != "" {
		commands = append(commands, fmt.Sprintf("%s route import-next-hop %s", prefix, peer.ImportNextHop))
	}
	if peer.ExportNextHop != "" {
		commands = append(commands, fmt.Sprintf("%s route export-next-hop %s", prefix, peer.ExportNextHop))
	}
	if peer.SetLocalPref != nil {
		if *peer.SetLocalPref {
			commands = append(commands, fmt.Sprintf("%s route set-local-pref", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s route set-local-pref disable", prefix))
		}
	}

	for _, a := range peer.AddOnImport {
		commands = append(commands, fmt.Sprintf("%s community add-on-import %s", prefix, a))
	}
	for _, a := range peer.AddOnExport {
		commands = append(commands, fmt.Sprintf("%s community add-on-export %s", prefix, a))
	}
	for _, a := range peer.Announce {
		commands = append(commands, fmt.Sprintf("%s community announce %s", prefix, a))
	}
	for _, r := range peer.RemoveCommunities {
		commands = append(commands, fmt.Sprintf("%s community remove-communities %s", prefix, r))
	}
	if peer.RemoveAllCommunities > 0 {
		commands = append(commands, fmt.Sprintf("%s community remove-all-communities %d", prefix, peer.RemoveAllCommunities))
	}
	if peer.InterpretCommunities != nil {
		if *peer.InterpretCommunities {
			commands = append(commands, fmt.Sprintf("%s community interpret-communities", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s community interpret-communities disable", prefix))
		}
	}
	if peer.AllowBlackholeCommunity != nil {
		if *peer.AllowBlackholeCommunity {
			commands = append(commands, fmt.Sprintf("%s community allow-blackhole-community", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s community allow-blackhole-community disable", prefix))
		}
	}
	if peer.BlackholeIn != nil {
		if *peer.BlackholeIn {
			commands = append(commands, fmt.Sprintf("%s community blackhole-in", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s community blackhole-in disable", prefix))
		}
	}
	if peer.BlackholeOut != nil {
		if *peer.BlackholeOut {
			commands = append(commands, fmt.Sprintf("%s community blackhole-out", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s community blackhole-out disable", prefix))
		}
	}

	if peer.FilterRPKI != nil {
		if *peer.FilterRPKI {
			commands = append(commands, fmt.Sprintf("%s filter filter-rpki", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s filter filter-rpki disable", prefix))
		}
	}
	if peer.FilterIRR != nil {
		if *peer.FilterIRR {
			commands = append(commands, fmt.Sprintf("%s filter filter-irr", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s filter filter-irr disable", prefix))
		}
	}
	if peer.FilterBogonRoutes != nil {
		if *peer.FilterBogonRoutes {
			commands = append(commands, fmt.Sprintf("%s filter filter-bogon-routes", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s filter filter-bogon-routes disable", prefix))
		}
	}
	if peer.FilterBogonASNs != nil {
		if *peer.FilterBogonASNs {
			commands = append(commands, fmt.Sprintf("%s filter filter-bogon-asns", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s filter filter-bogon-asns disable", prefix))
		}
	}
	if peer.FilterTransitASNs != nil {
		if *peer.FilterTransitASNs {
			commands = append(commands, fmt.Sprintf("%s filter filter-transit-asns", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s filter filter-transit-asns disable", prefix))
		}
	}
	if peer.FilterASSet != nil {
		if *peer.FilterASSet {
			commands = append(commands, fmt.Sprintf("%s filter filter-as-set", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s filter filter-as-set disable", prefix))
		}
	}
	if peer.FilterBlocklist != nil {
		if *peer.FilterBlocklist {
			commands = append(commands, fmt.Sprintf("%s filter filter-blocklist", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s filter filter-blocklist disable", prefix))
		}
	}
	if peer.FilterPrefixLength != nil {
		if *peer.FilterPrefixLength {
			commands = append(commands, fmt.Sprintf("%s filter filter-prefix-length", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s filter filter-prefix-length disable", prefix))
		}
	}
	if peer.FilterMaxPrefix != nil {
		if *peer.FilterMaxPrefix {
			commands = append(commands, fmt.Sprintf("%s filter filter-max-prefix", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s filter filter-max-prefix disable", prefix))
		}
	}
	if peer.FilterNeverViaRouteServers != nil {
		if *peer.FilterNeverViaRouteServers {
			commands = append(commands, fmt.Sprintf("%s filter filter-never-via-route-servers", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s filter filter-never-via-route-servers disable", prefix))
		}
	}
	if peer.FilterASPA != nil {
		if *peer.FilterASPA {
			commands = append(commands, fmt.Sprintf("%s filter filter-aspa", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s filter filter-aspa disable", prefix))
		}
	}
	if peer.StrictRPKI != nil {
		if *peer.StrictRPKI {
			commands = append(commands, fmt.Sprintf("%s filter strict-rpki", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s filter strict-rpki disable", prefix))
		}
	}
	if peer.IRRAcceptChildPrefixes != nil {
		if *peer.IRRAcceptChildPrefixes {
			commands = append(commands, fmt.Sprintf("%s filter irr-accept-child-prefixes", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s filter irr-accept-child-prefixes disable", prefix))
		}
	}
	for _, d := range peer.DontAnnounce {
		commands = append(commands, fmt.Sprintf("%s filter dont-announce %s", prefix, d))
	}
	for _, o := range peer.OnlyAnnounce {
		commands = append(commands, fmt.Sprintf("%s filter only-announce %s", prefix, o))
	}
	for _, p := range peer.Prefixes {
		commands = append(commands, fmt.Sprintf("%s filter prefixes %s", prefix, p))
	}
	if peer.ASSet != "" {
		commands = append(commands, fmt.Sprintf("%s filter as-set %s", prefix, peer.ASSet))
	}
	for _, a := range peer.ASSetMembers {
		commands = append(commands, fmt.Sprintf("%s filter as-set-members %d", prefix, a))
	}
	for _, d := range peer.DontReceive {
		commands = append(commands, fmt.Sprintf("%s filter dont-receive %s", prefix, d))
	}
	for _, o := range peer.OnlyReceive {
		commands = append(commands, fmt.Sprintf("%s filter only-receive %s", prefix, o))
	}

	if peer.ImportLimit4 > 0 {
		commands = append(commands, fmt.Sprintf("%s limit import-limit4 %d", prefix, peer.ImportLimit4))
	}
	if peer.ImportLimit6 > 0 {
		commands = append(commands, fmt.Sprintf("%s limit import-limit6 %d", prefix, peer.ImportLimit6))
	}
	if peer.ImportLimitViolation != "" && peer.ImportLimitViolation != "disable" {
		commands = append(commands, fmt.Sprintf("%s limit import-limit-violation %s", prefix, peer.ImportLimitViolation))
	}
	if peer.ReceiveLimit4 > 0 {
		commands = append(commands, fmt.Sprintf("%s limit receive-limit4 %d", prefix, peer.ReceiveLimit4))
	}
	if peer.ReceiveLimit6 > 0 {
		commands = append(commands, fmt.Sprintf("%s limit receive-limit6 %d", prefix, peer.ReceiveLimit6))
	}
	if peer.ExportLimit4 > 0 {
		commands = append(commands, fmt.Sprintf("%s limit export-limit4 %d", prefix, peer.ExportLimit4))
	}
	if peer.ExportLimit6 > 0 {
		commands = append(commands, fmt.Sprintf("%s limit export-limit6 %d", prefix, peer.ExportLimit6))
	}
	if peer.AutoImportLimits != nil {
		if *peer.AutoImportLimits {
			commands = append(commands, fmt.Sprintf("%s limit auto-import-limits", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s limit auto-import-limits disable", prefix))
		}
	}
	if peer.AutoASSet != nil {
		if *peer.AutoASSet {
			commands = append(commands, fmt.Sprintf("%s limit auto-as-set", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s limit auto-as-set disable", prefix))
		}
	}
	if peer.AutoASSetMembers != nil {
		if *peer.AutoASSetMembers {
			commands = append(commands, fmt.Sprintf("%s limit auto-as-set-members", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s limit auto-as-set-members disable", prefix))
		}
	}

	if peer.EnforceFirstAS != nil {
		if *peer.EnforceFirstAS {
			commands = append(commands, fmt.Sprintf("%s security enforce-first-as", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s security enforce-first-as disable", prefix))
		}
	}
	if peer.EnforcePeerNexthop != nil {
		if *peer.EnforcePeerNexthop {
			commands = append(commands, fmt.Sprintf("%s security enforce-peer-nexthop", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s security enforce-peer-nexthop disable", prefix))
		}
	}
	if peer.ForcePeerNexthop != nil {
		if *peer.ForcePeerNexthop {
			commands = append(commands, fmt.Sprintf("%s security force-peer-nexthop", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s security force-peer-nexthop disable", prefix))
		}
	}
	if peer.TTLSecurity != nil {
		if *peer.TTLSecurity {
			commands = append(commands, fmt.Sprintf("%s security ttl-security", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s security ttl-security disable", prefix))
		}
	}

	if peer.RRClient != nil {
		if *peer.RRClient {
			commands = append(commands, fmt.Sprintf("%s role route-reflector", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s role route-reflector disable", prefix))
		}
	}
	if peer.RSClient != nil {
		if *peer.RSClient {
			commands = append(commands, fmt.Sprintf("%s role route-server", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s role route-server disable", prefix))
		}
	}
	if peer.ConfederationMember != nil {
		if *peer.ConfederationMember {
			commands = append(commands, fmt.Sprintf("%s role confederation-member", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s role confederation-member disable", prefix))
		}
	}
	if peer.Role != "" {
		commands = append(commands, fmt.Sprintf("%s role role %s", prefix, peer.Role))
	}
	if peer.RequireRoles != nil {
		if *peer.RequireRoles {
			commands = append(commands, fmt.Sprintf("%s role require-roles", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s role require-roles disable", prefix))
		}
	}

	if peer.AddPathTX != nil {
		if *peer.AddPathTX {
			commands = append(commands, fmt.Sprintf("%s capability add-path-tx", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s capability add-path-tx disable", prefix))
		}
	}
	if peer.AddPathRX != nil {
		if *peer.AddPathRX {
			commands = append(commands, fmt.Sprintf("%s capability add-path-rx", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s capability add-path-rx disable", prefix))
		}
	}
	if peer.HonorGracefulShutdown != nil {
		if *peer.HonorGracefulShutdown {
			commands = append(commands, fmt.Sprintf("%s capability honor-graceful-shutdown", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s capability honor-graceful-shutdown disable", prefix))
		}
	}
	if peer.MPUnicast46 != nil {
		if *peer.MPUnicast46 {
			commands = append(commands, fmt.Sprintf("%s capability mp-unicast-46", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s capability mp-unicast-46 disable", prefix))
		}
	}
	if peer.AdvertiseHostname != nil {
		if *peer.AdvertiseHostname {
			commands = append(commands, fmt.Sprintf("%s capability advertise-hostname", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s capability advertise-hostname disable", prefix))
		}
	}
	if peer.DisableAfterError != nil {
		if *peer.DisableAfterError {
			commands = append(commands, fmt.Sprintf("%s capability disable-after-error", prefix))
		} else {
			commands = append(commands, fmt.Sprintf("%s capability disable-after-error disable", prefix))
		}
	}

	if peer.SessionGlobal != "" {
		commands = append(commands, fmt.Sprintf("%s hook session-global \"%s\"", prefix, peer.SessionGlobal))
	}
	if peer.PreImportFilter != "" {
		commands = append(commands, fmt.Sprintf("%s hook pre-import-filter \"%s\"", prefix, peer.PreImportFilter))
	}
	if peer.PostImportFilter != "" {
		commands = append(commands, fmt.Sprintf("%s hook post-import-filter \"%s\"", prefix, peer.PostImportFilter))
	}
	if peer.PreImportAccept != "" {
		commands = append(commands, fmt.Sprintf("%s hook pre-import-accept \"%s\"", prefix, peer.PreImportAccept))
	}
	if peer.PreExport != "" {
		commands = append(commands, fmt.Sprintf("%s hook pre-export \"%s\"", prefix, peer.PreExport))
	}
	if peer.PreExportFinal != "" {
		commands = append(commands, fmt.Sprintf("%s hook pre-export-final \"%s\"", prefix, peer.PreExportFinal))
	}

	return commands
}

func getBGPConfigForShowConfiguration() string {
	if bgpConfig == nil {
		loadBGPState()
	}

	if bgpConfig == nil || !isBGPConfigured() {
		return ""
	}

	var sb strings.Builder

	globalCmds := getBGPConfigCommands()
	if len(globalCmds) > 0 {
		for _, cmd := range globalCmds {
			sb.WriteString(cmd + "\n")
		}
		sb.WriteString("!\n")
	}

	if len(bgpConfig.Templates) > 0 {
		names := make([]string, 0, len(bgpConfig.Templates))
		for name := range bgpConfig.Templates {
			names = append(names, name)
		}
		sort.Strings(names)

		for _, name := range names {
			peer := bgpConfig.Templates[name]
			cmds := getPolicyCommands(name, peer)
			for _, cmd := range cmds {
				sb.WriteString(cmd + "\n")
			}
			sb.WriteString("!\n")
		}
	}

	if len(bgpConfig.Peers) > 0 {
		names := make([]string, 0, len(bgpConfig.Peers))
		for name := range bgpConfig.Peers {
			names = append(names, name)
		}
		sort.Strings(names)

		for _, name := range names {
			peer := bgpConfig.Peers[name]
			cmds := getPeerCommands(name, peer)
			for _, cmd := range cmds {
				sb.WriteString(cmd + "\n")
			}
			sb.WriteString("!\n")
		}
	}

	return sb.String()
}

func getBGPPeerNames() []string {
	if bgpConfig == nil {
		loadBGPState()
	}
	if bgpConfig == nil {
		return nil
	}
	names := make([]string, 0, len(bgpConfig.Peers))
	for name := range bgpConfig.Peers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func getBGPPolicyNames() []string {
	if bgpConfig == nil {
		loadBGPState()
	}
	if bgpConfig == nil {
		return nil
	}
	names := make([]string, 0, len(bgpConfig.Templates))
	for name := range bgpConfig.Templates {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

var bgpGlobalValueArity = map[string]int{
	"asn":                     1,
	"router-id":               1,
	"prefixes":                1,
	"local-communities":       1,
	"origin-communities":      1,
	"prefix-communities":      2,
	"authorized-providers":    2,
	"blocklist":               1,
	"blocklist-urls":          1,
	"blocklist-files":         1,
	"bogon-asns":              1,
	"transit-asns":            1,
	"bogons4":                 1,
	"bogons6":                 1,
	"rtr-server":              1,
	"irr-server":              1,
	"irr-query-timeout":       1,
	"bgpq-args":               1,
	"peeringdb-api-key":       1,
	"peeringdb-url":           1,
	"peeringdb-query-timeout": 1,
	"source4":                 1,
	"source6":                 1,
	"confederation":           1,
	"raw-config":              1,
}

var bgpPeerValueArity = map[string]int{
	"remote-as":   1,
	"neighbor":    1,
	"description": 1,
	"tags":        1,
	"policy":      1,
	"prefixes":    1,
	"as-set":      1,
}

func showBGPHelp(args []string) {
	if len(args) == 0 {
		fmt.Println("  accept-default                          Should default routes be accepted?")
		fmt.Println("  asn <INT>                               Autonomous System Number (Required)")
		fmt.Println("  authorized-providers <PFX> <ASN>")
		fmt.Println("                                          Map of origin ASN to authorized provider ASN list")
		fmt.Println("  bgpq-args \"<STR>\"                     Additional command line arguments to pass to bgpq4")
		fmt.Println("  blackhole-bogon-asns                    Should routes containing bogon ASNs be blackholed?")
		fmt.Println("  blocklist <STR>                         List of ASNs prefixes and IPs to block")
		fmt.Println("  blocklist-files <PATH>                  List of files to fetch blocklists from")
		fmt.Println("  blocklist-urls <URL>                    List of URLs to fetch blocklists from")
		fmt.Println("  bogon-asns <ASN>                        List of ASNs to consider bogons")
		fmt.Println("  bogons4 <CIDR>                          List of IPv4 bogons (override default)")
		fmt.Println("  bogons6 <CIDR>                          List of IPv6 bogons (override default)")
		fmt.Println("  confederation <INT>                     BGP confederation (RFC 5065)")
		fmt.Println("  default-route                           Add a default route")
		fmt.Println("  irr-query-timeout <INT>                 IRR query timeout in seconds")
		fmt.Println("  irr-server <STR>                        Internet routing registry server")
		fmt.Println("  keep-filtered                           Should filtered routes be kept in memory?")
		fmt.Println("  local-communities <TAG>                 Communities to add to locally originated prefixes")
		fmt.Println("  logging                                 BGP log viewer control")
		fmt.Println("  merge-paths                             Build ECMP routes from best and equivalent routes")
		fmt.Println("  no-accept                               Don't accept any routes from any peer")
		fmt.Println("  no-announce                             Don't announce any routes to any peer")
		fmt.Println("  origin-communities <TAG>                Communities to accept as locally originated routes")
		fmt.Println("  peer <NAME>                             Configure BGP peer")
		fmt.Println("  peeringdb-api-key \"<STR>\"             PeeringDB API key")
		fmt.Println("  peeringdb-cache                         Cache PeeringDB results")
		fmt.Println("  peeringdb-query-timeout <INT>")
		fmt.Println("                                          PeeringDB query timeout in seconds")
		fmt.Println("  peeringdb-url \"<URL>\"                 PeeringDB API URL")
		fmt.Println("  policy <NAME>                           Configure BGP policy/template")
		fmt.Println("  prefix-communities <CIDR> <TAG>")
		fmt.Println("                                          Map of prefix to community list to add")
		fmt.Println("  prefixes <CIDR>                         List of prefixes to announce")
		fmt.Println("  raw-config \"<TEXT>\"                   Global BIRD configuration injection")
		fmt.Println("  router-id <IPv4>                        Router ID IPv4 (dotted quad) (Required)")
		fmt.Println("  rpki-enable                             Enable RPKI protocol")
		fmt.Println("  rtr-server <STR>                        RPKI-to-router server")
		fmt.Println("  source4 <IPv4>                          Source IPv4 address")
		fmt.Println("  source6 <IPv6>                          Source IPv6 address")
		fmt.Println("  stun                                    Don't accept or announce any routes")
		fmt.Println("  system                                  System configuration (kernel, mrt, optimizer)")
		fmt.Println("  transit-asns <ASN>                      List of ASNs to consider transit providers")
		return
	}

	if arity, ok := bgpGlobalValueArity[args[0]]; ok && len(args) > arity {
		fmt.Println("  <cr>                                    Apply configuration")
		return
	}

	if isBGPGlobalFlag(args[0]) && len(args) >= 2 {
		if len(args) == 2 && args[1] == "disable" {
			fmt.Println("  <cr>                                    Apply configuration")
		} else {
			fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
		}
		return
	}

	switch args[0] {
	case "logging":
		switch len(args) {
		case 1:
			fmt.Println("  disable                                 Disable the BGP log viewer")
			fmt.Println("  enable                                  Enable the BGP log viewer")
		case 2:
			if args[1] == "enable" || args[1] == "disable" {
				fmt.Println("  <cr>                                    Apply configuration")
				return
			}
			fmt.Printf("unknown input `%s?'\n", args[1])
		default:
			fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
		}
	case "asn":
		fmt.Println("  <1-4294967295>                          Autonomous System Number")
	case "router-id":
		fmt.Println("  <A.B.C.D>                               Router ID in IPv4 dotted quad format")
	case "prefixes":
		fmt.Println("  <A.B.C.D/M>                             IPv4 prefix to announce")
		fmt.Println("  <X:X::X:X/M>                            IPv6 prefix to announce")
	case "local-communities", "origin-communities":
		fmt.Println("  <AA,NN>                                 Standard community")
		fmt.Println("  <AA:BB:CC>                              Large community")
	case "prefix-communities":
		if len(args) == 1 {
			fmt.Println("  <A.B.C.D/M>                             IPv4 prefix")
			fmt.Println("  <X:X::X:X/M>                            IPv6 prefix")
		} else {
			fmt.Println("  <AA,NN>                                 Standard community")
			fmt.Println("  <AA:BB:CC>                              Large community")
		}
	case "blocklist":
		fmt.Println("  <STR>                                   ASN, prefix, or IP to block")
	case "blocklist-urls":
		fmt.Println("  <URL>                                   URL to fetch blocklist from")
	case "blocklist-files":
		fmt.Println("  <PATH>                                  File path to blocklist")
	case "bogon-asns", "transit-asns":
		fmt.Println("  <ASN>                                   AS number")
	case "authorized-providers":
		if len(args) == 1 {
			fmt.Println("  <A.B.C.D/M>                             Origin prefix")
		} else {
			fmt.Println("  <ASN>                                   Authorized provider ASN")
		}
	case "rtr-server":
		fmt.Println("  <HOST:PORT>                             RPKI-to-router server address")
	case "irr-server":
		fmt.Println("  <HOSTNAME>                              IRR server hostname")
	case "irr-query-timeout", "peeringdb-query-timeout":
		fmt.Println("  <0-3600>                                Timeout in seconds")
	case "bgpq-args":
		fmt.Println("  \"<ARGS>\"                              Additional bgpq4 arguments")
	case "peeringdb-api-key":
		fmt.Println("  \"<KEY>\"                               PeeringDB API key")
	case "peeringdb-url":
		fmt.Println("  \"<URL>\"                               PeeringDB API URL")
	case "peeringdb-cache", "accept-default", "default-route", "merge-paths",
		"keep-filtered", "rpki-enable", "blackhole-bogon-asns", "no-announce",
		"no-accept", "stun":
		fmt.Println("  <cr>                                    Enable (set to true)")
		fmt.Println("  disable                                 Disable (set to false)")
	case "source4":
		fmt.Println("  <A.B.C.D>                               Source IPv4 address")
	case "source6":
		fmt.Println("  <X:X::X:X>                              Source IPv6 address")
	case "confederation":
		fmt.Println("  <1-4294967295>                          BGP confederation identifier")
	case "raw-config":
		fmt.Println("  \"<TEXT>\"                              BIRD configuration to inject")
	case "bogons4", "bogons6":
		fmt.Println("  <A.B.C.D/M>                             Bogon prefix")
	case "system":
		if len(args) == 1 {
			fmt.Println("  kernel                                  Kernel routing table configuration")
			fmt.Println("  mrt                                     MRT dump configuration")
			fmt.Println("  optimizer                               Route optimizer configuration")
			return
		}
		showBGPSystemHelp(args[1:])
	case "policy":
		if len(args) == 1 {
			fmt.Println("  <NAME>                                  Policy/template name")
			if names := getBGPPolicyNames(); len(names) > 0 {
				for _, name := range names {
					fmt.Printf("  %s\n", name)
				}
			}
			return
		}
		if len(args) == 2 {
			showBGPPolicyHelp(nil)
			return
		}
		showBGPPolicyHelp(args[2:])
	case "peer":
		if len(args) == 1 {
			fmt.Println("  <NAME>                                  Peer name")
			if names := getBGPPeerNames(); len(names) > 0 {
				for _, name := range names {
					fmt.Printf("  %s\n", name)
				}
			}
			return
		}
		if len(args) == 2 {
			showBGPPeerHelp(nil)
			return
		}
		showBGPPeerHelp(args[2:])
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
	}
}

func showBGPSystemHelp(args []string) {
	if len(args) == 0 {
		fmt.Println("  kernel                                  Kernel routing table configuration")
		fmt.Println("  mrt                                     MRT dump configuration")
		fmt.Println("  optimizer                               Route optimizer configuration")
		return
	}

	switch args[0] {
	case "kernel":
		if len(args) == 1 {
			fmt.Println("  accept4 <PROTO>                         List of BIRD protocols to import (IPv4)")
			fmt.Println("  accept6 <PROTO>                         List of BIRD protocols to import (IPv6)")
			fmt.Println("  export                                  Export routes to kernel routing table")
			fmt.Println("  learn                                   Should routes from kernel be learned?")
			fmt.Println("  reject-connected                        Don't export connected routes to kernel")
			fmt.Println("  reject4 <PROTO>                         List of BIRD protocols to not import (IPv4)")
			fmt.Println("  reject6 <PROTO>                         List of BIRD protocols to not import (IPv6)")
			fmt.Println("  scan-time <INT>                         Time between kernel scans")
			fmt.Println("  srd-communities <TAG>                   Communities to filter routes exported to kernel")
			fmt.Println("  statics <NET> <GW>                      List of static routes to include in BIRD")
			fmt.Println("  table <INT>                             Kernel table")
			return
		}
		switch args[1] {
		case "learn", "export", "reject-connected":
			fmt.Println("  <cr>                                    Enable (set to true)")
			fmt.Println("  disable                                 Disable (set to false)")
		case "table":
			fmt.Println("  <0-255>                                 Kernel routing table ID")
		case "scan-time":
			fmt.Println("  <1-3600>                                Scan interval in seconds")
		case "accept4", "accept6", "reject4", "reject6":
			fmt.Println("  <PROTO>                                 BIRD protocol name")
		case "statics":
			if len(args) == 2 {
				fmt.Println("  <A.B.C.D/M>                             Network prefix")
			} else {
				fmt.Println("  <A.B.C.D>                               Gateway address")
			}
		case "srd-communities":
			fmt.Println("  <AA:NN>                                 Community tag")
		}

	case "mrt":
		if len(args) == 1 {
			fmt.Println("  file <PATH>                             File to store MRT dumps")
			fmt.Println("  interval <INT>                          Number of seconds between dumps")
			fmt.Println("  table <STR>                             Routing table to read from")
			return
		}
		switch args[1] {
		case "file":
			fmt.Println("  <PATH>                                  MRT dump file path")
		case "interval":
			fmt.Println("  <1-86400>                               Interval in seconds")
		case "table":
			fmt.Println("  <NAME>                                  Routing table name")
		}

	case "optimizer":
		if len(args) == 1 {
			fmt.Println("  cache-size <INT>                        Probe results to store per peer")
			fmt.Println("  exit-on-cache-full                      Exit optimizer on cache full")
			fmt.Println("  latency-threshold <INT>                 Max allowable latency (ms)")
			fmt.Println("  modifier <INT>                          Amount to lower local pref for depreferred peers")
			fmt.Println("  packet-loss-threshold <FLOAT>")
			fmt.Println("                                          Max allowable packet loss (%)")
			fmt.Println("  probe-count <INT>                       Number of pings to send")
			fmt.Println("  probe-interval <INT>                    Seconds wait between optimizer runs")
			fmt.Println("  probe-timeout <INT>                     Seconds to wait before ICMP unanswered")
			fmt.Println("  probe-udp                               Use UDP probe (else ICMP)")
			fmt.Println("  targets <IP>                            List of probe targets")
			return
		}
		switch args[1] {
		case "targets":
			fmt.Println("  <A.B.C.D>                               Probe target IPv4 address")
			fmt.Println("  <X:X::X:X>                              Probe target IPv6 address")
		case "latency-threshold", "modifier", "probe-count", "probe-timeout",
			"probe-interval", "cache-size":
			fmt.Println("  <0-65535>                               Integer value")
		case "packet-loss-threshold":
			fmt.Println("  <0.0-100.0>                             Packet loss percentage")
		case "probe-udp", "exit-on-cache-full":
			fmt.Println("  <cr>                                    Enable (set to true)")
			fmt.Println("  disable                                 Disable (set to false)")
		}
	}
}

func showBGPPolicyHelp(args []string) {
	if len(args) == 0 {
		fmt.Println("  capability                              BGP capability configuration")
		fmt.Println("  community                               BGP community configuration")
		fmt.Println("  filter                                  Route filtering configuration")
		fmt.Println("  hook                                    BIRD configuration hooks")
		fmt.Println("  limit                                   Prefix limit configuration")
		fmt.Println("  role                                    BGP role configuration")
		fmt.Println("  route                                   Route attribute configuration")
		fmt.Println("  security                                Security configuration")
		return
	}

	switch args[0] {
	case "route":
		showBGPRouteHelp(args[1:])
	case "community":
		showBGPCommunityHelp(args[1:])
	case "filter":
		showBGPFilterHelp(args[1:])
	case "limit":
		showBGPLimitHelp(args[1:])
	case "security":
		showBGPSecurityHelp(args[1:])
	case "role":
		showBGPRoleHelp(args[1:])
	case "capability":
		showBGPCapabilityHelp(args[1:])
	case "hook":
		showBGPHookHelp(args[1:])
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
	}
}

func showBGPPeerHelp(args []string) {
	if len(args) == 0 {
		fmt.Println("  capability                              BGP capability configuration")
		fmt.Println("  community                               BGP community configuration")
		fmt.Println("  description \"<STR>\"                     Peer description")
		fmt.Println("  filter                                  Route filtering configuration")
		fmt.Println("  hook                                    BIRD configuration hooks")
		fmt.Println("  limit                                   Prefix limit configuration")
		fmt.Println("  neighbor <IP>                           List of neighbor IPs (IPv4/IPv6)")
		fmt.Println("  policy <NAME>                           Configuration policy to use")
		fmt.Println("  remote-as <INT>                         Remote ASN")
		fmt.Println("  role                                    BGP role configuration")
		fmt.Println("  route                                   Route attribute configuration")
		fmt.Println("  security                                Security configuration")
		fmt.Println("  session                                 BGP session configuration")
		fmt.Println("  shutdown                                Should the sessions be disabled?")
		fmt.Println("  tags <STR>                              Peer tags")
		return
	}

	if arity, ok := bgpPeerValueArity[args[0]]; ok && len(args) > arity {
		fmt.Println("  <cr>                                    Apply configuration")
		return
	}

	if args[0] == "shutdown" && len(args) >= 2 {
		if len(args) == 2 && args[1] == "disable" {
			fmt.Println("  <cr>                                    Apply configuration")
		} else {
			fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
		}
		return
	}

	switch args[0] {
	case "policy":
		fmt.Println("  <NAME>                                  Policy/template name")
		if names := getBGPPolicyNames(); len(names) > 0 {
			for _, name := range names {
				fmt.Printf("  %s\n", name)
			}
		}
	case "remote-as":
		fmt.Println("  <1-4294967295>                          Remote Autonomous System Number")
	case "neighbor":
		fmt.Println("  <A.B.C.D>                               Neighbor IPv4 address")
		fmt.Println("  <X:X::X:X>                              Neighbor IPv6 address")
	case "description":
		fmt.Println("  \"<TEXT>\"                              Peer description")
	case "tags":
		fmt.Println("  <TAG>                                   Peer tag")
	case "shutdown":
		fmt.Println("  <cr>                                    Shutdown this peer (disabled: true)")
	case "session":
		showBGPSessionHelp(args[1:])
	case "route":
		showBGPPeerRouteHelp(args[1:])
	case "community":
		showBGPCommunityHelp(args[1:])
	case "filter":
		showBGPFilterHelp(args[1:])
	case "limit":
		showBGPLimitHelp(args[1:])
	case "security":
		showBGPSecurityHelp(args[1:])
	case "role":
		showBGPRoleHelp(args[1:])
	case "capability":
		showBGPCapabilityHelp(args[1:])
	case "hook":
		showBGPHookHelp(args[1:])
	default:
		showBGPPolicyHelp(args)
	}
}

func showBGPSessionHelp(args []string) {
	if len(args) == 0 {
		fmt.Println("  bfd                                     Should BFD be enabled?")
		fmt.Println("  direct                                  Specify that the neighbor is directly connected")
		fmt.Println("  listen4 <IPv4>                          IPv4 BGP listen address")
		fmt.Println("  listen6 <IPv6>                          IPv6 BGP listen address")
		fmt.Println("  local-port <INT>                        Local TCP port")
		fmt.Println("  multihop                                Should BGP multihop be enabled?")
		fmt.Println("  neighbor-port <INT>                     Neighbor TCP port")
		fmt.Println("  passive                                 Should we listen passively?")
		fmt.Println("  password \"<STR>\"                        BGP MD5 password")
		return
	}

	if bgpSubHelpComplete(showBGPSessionHelp, args) {
		fmt.Println("  <cr>                                    Apply configuration")
		return
	}

	switch args[0] {
	case "password":
		fmt.Println("  \"<TEXT>\"                              BGP MD5 password")
	case "multihop", "passive", "direct", "bfd":
		fmt.Println("  <cr>                                    Enable (set to true)")
		fmt.Println("  disable                                 Disable (set to false)")
	case "listen4":
		fmt.Println("  <A.B.C.D>                               IPv4 listen address")
	case "listen6":
		fmt.Println("  <X:X::X:X>                              IPv6 listen address")
	case "local-port", "neighbor-port":
		fmt.Println("  <1-65535>                               TCP port number")
	}
}

func showBGPPeerRouteHelp(args []string) {
	if len(args) == 0 {
		showBGPRouteHelp(nil)
		return
	}

	switch args[0] {
	case "import-next-hop":
		fmt.Println("  <A.B.C.D>                               IPv4 next hop address")
		fmt.Println("  <X:X::X:X>                              IPv6 next hop address")
	case "export-next-hop":
		fmt.Println("  <A.B.C.D>                               IPv4 next hop address")
		fmt.Println("  <X:X::X:X>                              IPv6 next hop address")
	case "set-local-pref":
		fmt.Println("  <cr>                                    Enable (set to true)")
		fmt.Println("  disable                                 Disable (set to false)")
	default:
		showBGPRouteHelp(args)
	}
}

func showBGPRouteHelp(args []string) {
	if len(args) == 0 {
		fmt.Println("  allow-local-as                          Should routes originated by the local ASN be accepted?")
		fmt.Println("  announce-all                            Should all routes be exported to this peer?")
		fmt.Println("  announce-default                        Should a default route be exported to this peer?")
		fmt.Println("  announce-originated                     Should locally originated routes be announced?")
		fmt.Println("  as-prefs <ASN> <INT>                    Map of ASN to import local pref")
		fmt.Println("  clear-path                              Remove all ASNs from path (before prepends)")
		fmt.Println("  default-local-pref <INT>                Default value for local preference")
		fmt.Println("  export-next-hop <IP>                    Rewrite BGP next hop before announcing (peer-only)")
		fmt.Println("  import-next-hop <IP>                    Rewrite BGP next hop before importing (peer-only)")
		fmt.Println("  local-pref <INT>                        BGP local preference")
		fmt.Println("  local-pref4 <INT>                       IPv4 BGP local preference")
		fmt.Println("  local-pref6 <INT>                       IPv6 BGP local preference")
		fmt.Println("  next-hop-self                           Should BGP next-hop-self be enabled?")
		fmt.Println("  next-hop-self-ebgp                      Should BGP next-hop-self for eBGP be enabled?")
		fmt.Println("  next-hop-self-ibgp                      Should BGP next-hop-self for iBGP be enabled?")
		fmt.Println("  prefer-older-routes                     Prefer older routes instead of comparing router IDs")
		fmt.Println("  prepend-path <ASN>                      List of ASNs to prepend")
		fmt.Println("  prepends <INT>                          Number of times to prepend local AS on export")
		fmt.Println("  remove-private-asns                     Should private ASNs be removed from path?")
		fmt.Println("  set-local-pref                          Should an explicit local pref be set? (peer-only)")
		fmt.Println("  transit-lock <STR>                      Reject routes not transited by an AS in this list")
		return
	}
	if bgpSubHelpComplete(showBGPRouteHelp, args) {
		fmt.Println("  <cr>                                    Apply configuration")
		return
	}

	switch args[0] {
	case "local-pref", "local-pref4", "local-pref6", "default-local-pref":
		fmt.Println("  <0-65535>                               Local preference value")
	case "allow-local-as", "remove-private-asns", "prefer-older-routes",
		"announce-default", "announce-originated", "announce-all",
		"next-hop-self", "next-hop-self-ebgp", "next-hop-self-ibgp",
		"clear-path", "set-local-pref":
		fmt.Println("  <cr>                                    Enable (set to true)")
		fmt.Println("  disable                                 Disable (set to false)")
	case "prepends":
		fmt.Println("  <0-10>                                  Number of times to prepend")
	case "prepend-path":
		fmt.Println("  <ASN>                                   AS number to prepend")
	case "transit-lock":
		fmt.Println("  <ASN>                                   Required transit AS number")
	case "as-prefs":
		if len(args) == 1 {
			fmt.Println("  <ASN>                                   AS number")
		} else {
			fmt.Println("  <0-65535>                               Local preference value")
		}
	case "import-next-hop", "export-next-hop":
		fmt.Println("  <IP>                                    IP address for next-hop rewrite")
	}
}

func showBGPCommunityHelp(args []string) {
	if len(args) == 0 {
		fmt.Println("  add-on-export <TAG>                     List of communities to add to all exported routes")
		fmt.Println("  add-on-import <TAG>                     List of communities to add to all imported routes")
		fmt.Println("  allow-blackhole-community               Allow sending routes with blackhole community?")
		fmt.Println("  announce <TAG>                          Announce all routes matching these communities")
		fmt.Println("  blackhole-in                            Should imported routes be blackholed?")
		fmt.Println("  blackhole-out                           Should exported routes be blackholed?")
		fmt.Println("  community-prefs <TAG> <INT> Map of community to import local pref")
		fmt.Println("  interpret-communities                   Should well-known BGP communities be interpreted?")
		fmt.Println("  prefix-communities <CIDR> <TAG>")
		fmt.Println("                                          Map of prefix to community list to add")
		fmt.Println("  remove-all-communities <ASN>")
		fmt.Println("                                          Remove all communities beginning with this value")
		fmt.Println("  remove-communities <TAG>                List of communities to remove before export")
		return
	}
	if bgpSubHelpComplete(showBGPCommunityHelp, args) {
		fmt.Println("  <cr>                                    Apply configuration")
		return
	}

	switch args[0] {
	case "add-on-import", "add-on-export", "announce", "remove-communities":
		fmt.Println("  <AA:NN>                                 Community tag")
	case "remove-all-communities":
		fmt.Println("  <ASN>                                   AS number")
	case "prefix-communities":
		if len(args) == 1 {
			fmt.Println("  <A.B.C.D/M>                             IPv4 prefix")
			fmt.Println("  <X:X::X:X/M>                            IPv6 prefix")
		} else {
			fmt.Println("  <AA:NN>                                 Community tag")
		}
	case "interpret-communities", "allow-blackhole-community", "blackhole-in", "blackhole-out":
		fmt.Println("  <cr>                                    Enable (set to true)")
		fmt.Println("  disable                                 Disable (set to false)")
	case "community-prefs":
		if len(args) == 1 {
			fmt.Println("  <AA:NN>                                 Community tag")
		} else {
			fmt.Println("  <0-65535>                               Local preference value")
		}
	}
}

func showBGPFilterHelp(args []string) {
	if len(args) == 0 {
		fmt.Println("  as-set <STR>                            Peer's as-set for filtering")
		fmt.Println("  as-set-members <ASN>                    AS set members (For filter-as-set)")
		fmt.Println("  dont-announce <CIDR>                    Don't announce these prefixes to the peer")
		fmt.Println("  dont-receive <CIDR>                     Don't receive these prefixes from the peer")
		fmt.Println("  filter-as-set                           Reject routes not originated by ASN within AS set")
		fmt.Println("  filter-aspa                             Reject routes not originated by authorized provider")
		fmt.Println("  filter-blocklist                        Reject ASNs prefixes and IPs in global blocklist")
		fmt.Println("  filter-bogon-asns                       Should paths containing a bogon ASN be rejected?")
		fmt.Println("  filter-bogon-routes                     Should bogon prefixes be rejected?")
		fmt.Println("  filter-irr                              Should IRR filtering be applied?")
		fmt.Println("  filter-max-prefix                       Should max prefix filtering be applied?")
		fmt.Println("  filter-never-via-route-servers")
		fmt.Println("                                          Filter routes reported to never be via RS")
		fmt.Println("  filter-prefix-length                    Should too large/small prefixes be rejected?")
		fmt.Println("  filter-rpki                             Should RPKI invalids be rejected?")
		fmt.Println("  filter-transit-asns                     Should paths containing transit-free ASNs be rejected?")
		fmt.Println("  irr-accept-child-prefixes               Accept prefixes from covering parent IRR objects")
		fmt.Println("  only-announce <CIDR>                    Only announce these prefixes to the peer")
		fmt.Println("  only-receive <CIDR>                     Only receive these prefixes from the peer")
		fmt.Println("  prefixes <CIDR>                         Prefixes to accept (Inbound Filter)")
		fmt.Println("  strict-rpki                             Should only RPKI valids be accepted?")
		return
	}
	if bgpSubHelpComplete(showBGPFilterHelp, args) {
		fmt.Println("  <cr>                                    Apply configuration")
		return
	}

	switch args[0] {
	case "filter-rpki", "filter-irr", "filter-bogon-routes", "filter-bogon-asns",
		"filter-transit-asns", "filter-as-set", "filter-blocklist",
		"filter-prefix-length", "filter-max-prefix", "filter-never-via-route-servers",
		"filter-aspa", "strict-rpki", "irr-accept-child-prefixes":
		fmt.Println("  <cr>                                    Enable (set to true)")
		fmt.Println("  disable                                 Disable (set to false)")
	case "dont-announce", "only-announce", "prefixes", "dont-receive", "only-receive":
		fmt.Println("  <A.B.C.D/M>                             IPv4 prefix")
		fmt.Println("  <X:X::X:X/M>                            IPv6 prefix")
	case "as-set":
		fmt.Println("  <NAME>                                  AS set name")
	case "as-set-members":
		fmt.Println("  <ASN>                                   AS number")
	}
}

func showBGPLimitHelp(args []string) {
	if len(args) == 0 {
		fmt.Println("  auto-as-set                             Get as-set automatically from PeeringDB")
		fmt.Println("  auto-as-set-members                     Get AS set members automatically from peer IRR")
		fmt.Println("  auto-import-limits                      Get import limits automatically from PeeringDB")
		fmt.Println("  export-limit-violation <STR>")
		fmt.Println("                                          Action when export limit is tripped")
		fmt.Println("  export-limit4 <INT>                     Max IPv4 prefixes to export")
		fmt.Println("  export-limit6 <INT>                     Max IPv6 prefixes to export")
		fmt.Println("  import-limit-violation <STR>")
		fmt.Println("                                          Action when import limit is tripped")
		fmt.Println("  import-limit4 <INT>                     Max IPv4 prefixes to import")
		fmt.Println("  import-limit6 <INT>                     Max IPv6 prefixes to import")
		fmt.Println("  receive-limit-violation <STR>")
		fmt.Println("                                          Action when receive limit is tripped")
		fmt.Println("  receive-limit4 <INT>                    Max IPv4 prefixes to accept")
		fmt.Println("  receive-limit6 <INT>                    Max IPv6 prefixes to accept")
		return
	}
	if bgpSubHelpComplete(showBGPLimitHelp, args) {
		fmt.Println("  <cr>                                    Apply configuration")
		return
	}

	switch args[0] {
	case "import-limit4", "import-limit6", "receive-limit4", "receive-limit6",
		"export-limit4", "export-limit6":
		fmt.Println("  <0-10000000>                            Maximum prefix count")
	case "import-limit-violation", "receive-limit-violation", "export-limit-violation":
		fmt.Println("  block                                   Block new routes")
		fmt.Println("  disable                                 Disable the session")
		fmt.Println("  restart                                 Restart the session")
		fmt.Println("  warn                                    Log a warning")
	case "auto-import-limits", "auto-as-set", "auto-as-set-members":
		fmt.Println("  <cr>                                    Enable (set to true)")
		fmt.Println("  disable                                 Disable (set to false)")
	}
}

func showBGPSecurityHelp(args []string) {
	if len(args) == 0 {
		fmt.Println("  enforce-first-as                        Accept routes only if first AS equals peer ASN")
		fmt.Println("  enforce-peer-nexthop                    Accept routes only if next hop equals peer IP")
		fmt.Println("  force-peer-nexthop                      Rewrite nexthop to peer address")
		fmt.Println("  ttl-security                            RFC 5082 Generalized TTL Security Mechanism")
		return
	}
	if bgpSubHelpComplete(showBGPSecurityHelp, args) {
		fmt.Println("  <cr>                                    Apply configuration")
		return
	}

	switch args[0] {
	case "enforce-first-as", "enforce-peer-nexthop", "force-peer-nexthop", "ttl-security":
		fmt.Println("  <cr>                                    Enable (set to true)")
		fmt.Println("  disable                                 Disable (set to false)")
	}
}

func showBGPRoleHelp(args []string) {
	if len(args) == 0 {
		fmt.Println("  confederation-member                    Should this peer be a member of local confederation?")
		fmt.Println("  require-roles                           Require RFC 9234 BGP roles")
		fmt.Println("  role <STR>                              RFC 9234 Local BGP role")
		fmt.Println("  route-reflector                         Set this peer as a route reflector")
		fmt.Println("  route-server                            Set this peer as a route server")
		return
	}
	if bgpSubHelpComplete(showBGPRoleHelp, args) {
		fmt.Println("  <cr>                                    Apply configuration")
		return
	}

	switch args[0] {
	case "route-reflector", "route-server", "confederation-member", "require-roles":
		fmt.Println("  <cr>                                    Enable (set to true)")
		fmt.Println("  disable                                 Disable (set to false)")
	case "role":
		fmt.Println("  customer                                Customer role")
		fmt.Println("  peer                                    Peer role")
		fmt.Println("  provider                                Provider role")
		fmt.Println("  rs                                      Route server role")
		fmt.Println("  rs-client                               Route server client role")
	}
}

func showBGPCapabilityHelp(args []string) {
	if len(args) == 0 {
		fmt.Println("  add-path-rx                             Enable BGP additional paths on import")
		fmt.Println("  add-path-tx                             Enable BGP additional paths on export")
		fmt.Println("  advertise-hostname                      Advertise hostname capability")
		fmt.Println("  disable-after-error                     Disable peer after error")
		fmt.Println("  honor-graceful-shutdown                 Should RFC8326 graceful shutdown be enabled?")
		fmt.Println("  mp-unicast-46                           Multiprotocol IPv4 and IPv6 unicast")
		return
	}
	if bgpSubHelpComplete(showBGPCapabilityHelp, args) {
		fmt.Println("  <cr>                                    Apply configuration")
		return
	}

	switch args[0] {
	case "add-path-tx", "add-path-rx", "honor-graceful-shutdown", "mp-unicast-46",
		"advertise-hostname", "disable-after-error":
		fmt.Println("  <cr>                                    Enable (set to true)")
		fmt.Println("  disable                                 Disable (set to false)")
	}
}

func showBGPHookHelp(args []string) {
	if len(args) == 0 {
		fmt.Println("  post-import-filter \"<STR>\" Config to add after filtering section of import")
		fmt.Println("  pre-export \"<STR>\"                    Config to add before export policy")
		fmt.Println("  pre-export-final \"<STR>\"              Config to add after export policy before final term")
		fmt.Println("  pre-import-accept \"<STR>\"             Config to add before final accept term import")
		fmt.Println("  pre-import-filter \"<STR>\" Config to add before filtering section of import")
		fmt.Println("  session-global \"<STR>\"                Config to add to session before BGP protocols")
		return
	}
	if bgpSubHelpComplete(showBGPHookHelp, args) {
		fmt.Println("  <cr>                                    Apply configuration")
		return
	}

	switch args[0] {
	case "session-global", "pre-import-filter", "post-import-filter",
		"pre-import-accept", "pre-export", "pre-export-final":
		fmt.Println("  \"<TEXT>\"                              BIRD configuration code")
	}
}

func showDeleteBGPHelp(args []string) {
	ensureBGPConfigLoaded()

	if len(args) == 0 {
		fmt.Println("  accept-default                          Remove accept-default flag")
		if bgpConfig != nil && bgpConfig.Global.ASN > 0 {
			fmt.Printf("  asn %d                    Remove ASN configuration\n", bgpConfig.Global.ASN)
		} else {
			fmt.Println("  asn                                     Remove ASN configuration")
		}
		fmt.Println("  authorized-providers <PFX>              Remove authorized provider entry")
		fmt.Println("  bgpq-args                               Remove bgpq-args")
		fmt.Println("  blackhole-bogon-asns                    Remove blackhole-bogon-asns flag")
		fmt.Println("  blocklist <STR>                         Remove blocklist entry")
		fmt.Println("  blocklist-files <PATH>                  Remove blocklist file entry")
		fmt.Println("  blocklist-urls <URL>                    Remove blocklist URL entry")
		fmt.Println("  bogon-asns <ASN>                        Remove bogon ASN entry")
		fmt.Println("  bogons4 <CIDR>                          Remove IPv4 bogon entry")
		fmt.Println("  bogons6 <CIDR>                          Remove IPv6 bogon entry")
		fmt.Println("  confederation                           Remove confederation")
		fmt.Println("  default-route                           Remove default-route flag")
		fmt.Println("  irr-query-timeout                       Remove irr-query-timeout")
		fmt.Println("  irr-server                              Remove irr-server")
		fmt.Println("  keep-filtered                           Remove keep-filtered flag")
		fmt.Println("  local-communities <TAG>                 Remove local community entry")
		fmt.Println("  merge-paths                             Remove merge-paths flag")
		fmt.Println("  no-accept                               Remove no-accept flag")
		fmt.Println("  no-announce                             Remove no-announce flag")
		fmt.Println("  origin-communities <TAG>                Remove origin community entry")
		fmt.Println("  peer <NAME>                             Delete BGP peer")
		fmt.Println("  peeringdb-api-key                       Remove PeeringDB API key")
		fmt.Println("  peeringdb-cache                         Remove peeringdb-cache flag")
		fmt.Println("  peeringdb-query-timeout                 Remove PeeringDB query timeout")
		fmt.Println("  peeringdb-url                           Remove PeeringDB URL")
		fmt.Println("  policy <NAME>                           Delete BGP policy")
		fmt.Println("  prefix-communities <CIDR>               Remove prefix community entry")
		fmt.Println("  prefixes <CIDR>                         Remove prefix from announcement list")
		fmt.Println("  raw-config                              Remove raw BIRD config")
		if bgpConfig != nil && bgpConfig.Global.RouterID != "" {
			fmt.Printf("  router-id %s            Remove router ID\n", bgpConfig.Global.RouterID)
		} else {
			fmt.Println("  router-id                               Remove router ID")
		}
		fmt.Println("  rpki-enable                             Remove rpki-enable flag")
		fmt.Println("  rtr-server                              Remove RTR server")
		fmt.Println("  source4                                 Remove source IPv4")
		fmt.Println("  source6                                 Remove source IPv6")
		fmt.Println("  stun                                    Remove stun flag")
		fmt.Println("  system                                  Delete system configuration")
		fmt.Println("  transit-asns <ASN>                      Remove transit ASN entry")
		return
	}

	switch args[0] {
	case "policy":
		if len(args) == 1 {
			fmt.Println("  <NAME>                                  Policy name")
			if names := getBGPPolicyNames(); len(names) > 0 {
				for _, name := range names {
					fmt.Printf("  %s\n", name)
				}
			}
			return
		}
		if len(args) == 2 {
			fmt.Println("  <cr>                                    Delete entire policy")
			fmt.Println("  capability                              Delete capability option")
			fmt.Println("  community                               Delete community option")
			fmt.Println("  filter                                  Delete filter option")
			fmt.Println("  hook                                    Delete hook option")
			fmt.Println("  limit                                   Delete limit option")
			fmt.Println("  role                                    Delete role option")
			fmt.Println("  route                                   Delete route option")
			fmt.Println("  security                                Delete security option")
			return
		}
		if len(args) >= 3 {
			policyName := args[1]
			policy := lookupBGPEntity("policy", policyName)
			switch args[2] {
			case "announce":
				if policy != nil && len(policy.Announce) > 0 {
					for _, v := range policy.Announce {
						fmt.Printf("  %s\n", v)
					}
				} else {
					fmt.Println("  <TAG>                                   Community to remove")
				}
			case "dont-announce":
				if policy != nil && len(policy.DontAnnounce) > 0 {
					for _, v := range policy.DontAnnounce {
						fmt.Printf("  %s\n", v)
					}
				} else {
					fmt.Println("  <CIDR>                                  Prefix to remove")
				}
			case "only-announce":
				if policy != nil && len(policy.OnlyAnnounce) > 0 {
					for _, v := range policy.OnlyAnnounce {
						fmt.Printf("  %s\n", v)
					}
				} else {
					fmt.Println("  <CIDR>                                  Prefix to remove")
				}
			case "add-on-import":
				if policy != nil && len(policy.AddOnImport) > 0 {
					for _, v := range policy.AddOnImport {
						fmt.Printf("  %s\n", v)
					}
				} else {
					fmt.Println("  <TAG>                                   Community to remove")
				}
			case "add-on-export":
				if policy != nil && len(policy.AddOnExport) > 0 {
					for _, v := range policy.AddOnExport {
						fmt.Printf("  %s\n", v)
					}
				} else {
					fmt.Println("  <TAG>                                   Community to remove")
				}
			case "remove-communities":
				if policy != nil && len(policy.RemoveCommunities) > 0 {
					for _, v := range policy.RemoveCommunities {
						fmt.Printf("  %s\n", v)
					}
				} else {
					fmt.Println("  <TAG>                                   Community to remove")
				}
			case "dont-receive":
				if policy != nil && len(policy.DontReceive) > 0 {
					for _, v := range policy.DontReceive {
						fmt.Printf("  %s\n", v)
					}
				} else {
					fmt.Println("  <CIDR>                                  Prefix to remove")
				}
			case "only-receive":
				if policy != nil && len(policy.OnlyReceive) > 0 {
					for _, v := range policy.OnlyReceive {
						fmt.Printf("  %s\n", v)
					}
				} else {
					fmt.Println("  <CIDR>                                  Prefix to remove")
				}
			case "transit-lock":
				if policy != nil && len(policy.TransitLock) > 0 {
					for _, v := range policy.TransitLock {
						fmt.Printf("  %s\n", v)
					}
				} else {
					fmt.Println("  <STR>                                   Entry to remove")
				}
			case "prepend-path":
				if policy != nil && len(policy.PrependPath) > 0 {
					for _, v := range policy.PrependPath {
						fmt.Printf("  %d\n", v)
					}
				} else {
					fmt.Println("  <ASN>                                   ASN to remove")
				}
			case "as-prefs":
				fmt.Println("  <ASN>                                   ASN to remove")
				if policy != nil && len(policy.ASPrefs) > 0 {
					for asn, pref := range policy.ASPrefs {
						fmt.Printf("      %d %d\n", asn, pref)
					}
				}
			case "prefix-communities":
				if policy != nil && len(policy.PrefixCommunities) > 0 {
					for k := range policy.PrefixCommunities {
						fmt.Printf("  %s\n", k)
					}
				} else {
					fmt.Println("  <CIDR>                                  Prefix to remove")
				}
			case "community-prefs":
				fmt.Println("  <TAG>                                   Community to remove")
				if policy != nil && len(policy.CommunityPrefs) > 0 {
					for k, v := range policy.CommunityPrefs {
						fmt.Printf("      %s %d\n", k, v)
					}
				}
			case "community":
				if len(args) == 3 {
					showDeleteGroupHelp("community", "policy", policyName)
				} else {
					showDeleteGroupSubOptionValues(args[3], policy)
				}
			case "filter":
				if len(args) == 3 {
					showDeleteGroupHelp("filter", "policy", policyName)
				} else {
					showDeleteGroupSubOptionValues(args[3], policy)
				}
			case "route":
				if len(args) == 3 {
					showDeleteGroupHelp("route", "policy", policyName)
				} else {
					showDeleteGroupSubOptionValues(args[3], policy)
				}
			case "session":
				if len(args) == 3 {
					showDeleteGroupHelp("session", "policy", policyName)
				} else {
					showDeleteGroupSubOptionValues(args[3], policy)
				}
			case "limit":
				if len(args) == 3 {
					showDeleteGroupHelp("limit", "policy", policyName)
				} else {
					showDeleteGroupSubOptionValues(args[3], policy)
				}
			case "capability":
				if len(args) == 3 {
					showDeleteGroupHelp("capability", "policy", policyName)
				} else {
					showDeleteGroupSubOptionValues(args[3], policy)
				}
			case "security":
				if len(args) == 3 {
					showDeleteGroupHelp("security", "policy", policyName)
				} else {
					showDeleteGroupSubOptionValues(args[3], policy)
				}
			case "role":
				if len(args) == 3 {
					showDeleteGroupHelp("role", "policy", policyName)
				} else {
					showDeleteGroupSubOptionValues(args[3], policy)
				}
			case "hook":
				if len(args) == 3 {
					showDeleteGroupHelp("hook", "policy", policyName)
				} else {
					showDeleteGroupSubOptionValues(args[3], policy)
				}
			default:
				showDeleteGroupHelp(args[2], "policy", policyName)
			}
		}

	case "peer":
		if len(args) == 1 {
			fmt.Println("  <NAME>                                  Peer name")
			if names := getBGPPeerNames(); len(names) > 0 {
				for _, name := range names {
					fmt.Printf("  %s\n", name)
				}
			}
			return
		}
		if len(args) == 2 {
			peerName := args[1]
			fmt.Println("  <cr>                                    Delete entire peer")
			fmt.Println("  capability                              Delete capability option")
			fmt.Println("  community                               Delete community option")
			fmt.Println("  description                             Remove description")
			fmt.Println("  filter                                  Delete filter option")
			fmt.Println("  hook                                    Delete hook option")
			fmt.Println("  limit                                   Delete limit option")
			if peer, ok := bgpConfig.Peers[peerName]; ok && len(peer.Neighbors) > 0 {
				fmt.Println("  neighbor                                Remove specific neighbor")
				fmt.Println("                                          Configured neighbors:")
				for _, n := range peer.Neighbors {
					fmt.Printf("      %s\n", n)
				}
			} else {
				fmt.Println("  neighbor <IP>                           Remove specific neighbor")
			}
			fmt.Println("  policy                                  Remove template assignment")
			fmt.Println("  remote-as                               Remove remote ASN")
			fmt.Println("  role                                    Delete role option")
			fmt.Println("  route                                   Delete route option")
			fmt.Println("  security                                Delete security option")
			fmt.Println("  session                                 Delete session option")
			fmt.Println("  shutdown                                Remove shutdown flag (enable peer)")
			if peer, ok := bgpConfig.Peers[peerName]; ok && len(peer.Tags) > 0 {
				fmt.Println("  tags                                    Remove specific tag")
				fmt.Println("                                          Configured tags:")
				for _, t := range peer.Tags {
					fmt.Printf("      %s\n", t)
				}
			} else {
				fmt.Println("  tags <STR>                              Remove specific tag")
			}
			return
		}
		if len(args) >= 3 {
			peerName := args[1]
			peer := lookupBGPEntity("peer", peerName)
			switch args[2] {
			case "neighbor":
				if peer != nil && len(peer.Neighbors) > 0 {
					for _, n := range peer.Neighbors {
						fmt.Printf("  %s\n", n)
					}
				} else {
					fmt.Println("  <IP>                                    Neighbor IP address")
				}
			case "tags":
				if peer != nil && len(peer.Tags) > 0 {
					for _, t := range peer.Tags {
						fmt.Printf("  %s\n", t)
					}
				} else {
					fmt.Println("  <STR>                                   Tag to remove")
				}
			case "announce":
				if peer != nil && len(peer.Announce) > 0 {
					for _, v := range peer.Announce {
						fmt.Printf("  %s\n", v)
					}
				} else {
					fmt.Println("  <TAG>                                   Community to remove")
				}
			case "dont-announce":
				if peer != nil && len(peer.DontAnnounce) > 0 {
					for _, v := range peer.DontAnnounce {
						fmt.Printf("  %s\n", v)
					}
				} else {
					fmt.Println("  <CIDR>                                  Prefix to remove")
				}
			case "only-announce":
				if peer != nil && len(peer.OnlyAnnounce) > 0 {
					for _, v := range peer.OnlyAnnounce {
						fmt.Printf("  %s\n", v)
					}
				} else {
					fmt.Println("  <CIDR>                                  Prefix to remove")
				}
			case "add-on-import":
				if peer != nil && len(peer.AddOnImport) > 0 {
					for _, v := range peer.AddOnImport {
						fmt.Printf("  %s\n", v)
					}
				} else {
					fmt.Println("  <TAG>                                   Community to remove")
				}
			case "add-on-export":
				if peer != nil && len(peer.AddOnExport) > 0 {
					for _, v := range peer.AddOnExport {
						fmt.Printf("  %s\n", v)
					}
				} else {
					fmt.Println("  <TAG>                                   Community to remove")
				}
			case "remove-communities":
				if peer != nil && len(peer.RemoveCommunities) > 0 {
					for _, v := range peer.RemoveCommunities {
						fmt.Printf("  %s\n", v)
					}
				} else {
					fmt.Println("  <TAG>                                   Community to remove")
				}
			case "dont-receive":
				if peer != nil && len(peer.DontReceive) > 0 {
					for _, v := range peer.DontReceive {
						fmt.Printf("  %s\n", v)
					}
				} else {
					fmt.Println("  <CIDR>                                  Prefix to remove")
				}
			case "only-receive":
				if peer != nil && len(peer.OnlyReceive) > 0 {
					for _, v := range peer.OnlyReceive {
						fmt.Printf("  %s\n", v)
					}
				} else {
					fmt.Println("  <CIDR>                                  Prefix to remove")
				}
			case "prefixes":
				if peer != nil && len(peer.Prefixes) > 0 {
					for _, v := range peer.Prefixes {
						fmt.Printf("  %s\n", v)
					}
				} else {
					fmt.Println("  <CIDR>                                  Prefix to remove")
				}
			case "transit-lock":
				if peer != nil && len(peer.TransitLock) > 0 {
					for _, v := range peer.TransitLock {
						fmt.Printf("  %s\n", v)
					}
				} else {
					fmt.Println("  <STR>                                   Entry to remove")
				}
			case "prepend-path":
				if peer != nil && len(peer.PrependPath) > 0 {
					for _, v := range peer.PrependPath {
						fmt.Printf("  %d\n", v)
					}
				} else {
					fmt.Println("  <ASN>                                   ASN to remove")
				}
			case "as-set-members":
				if peer != nil && len(peer.ASSetMembers) > 0 {
					for _, v := range peer.ASSetMembers {
						fmt.Printf("  %d\n", v)
					}
				} else {
					fmt.Println("  <ASN>                                   ASN to remove")
				}
			case "as-prefs":
				fmt.Println("  <ASN>                                   ASN to remove")
				if peer != nil && len(peer.ASPrefs) > 0 {
					for asn, pref := range peer.ASPrefs {
						fmt.Printf("      %d %d\n", asn, pref)
					}
				}
			case "prefix-communities":
				if peer != nil && len(peer.PrefixCommunities) > 0 {
					for k := range peer.PrefixCommunities {
						fmt.Printf("  %s\n", k)
					}
				} else {
					fmt.Println("  <CIDR>                                  Prefix to remove")
				}
			case "community-prefs":
				fmt.Println("  <TAG>                                   Community to remove")
				if peer != nil && len(peer.CommunityPrefs) > 0 {
					for k, v := range peer.CommunityPrefs {
						fmt.Printf("      %s %d\n", k, v)
					}
				}
			case "community":
				if len(args) == 3 {
					showDeleteGroupHelp("community", "peer", peerName)
				} else {
					showDeleteGroupSubOptionValues(args[3], peer)
				}
			case "filter":
				if len(args) == 3 {
					showDeleteGroupHelp("filter", "peer", peerName)
				} else {
					showDeleteGroupSubOptionValues(args[3], peer)
				}
			case "route":
				if len(args) == 3 {
					showDeleteGroupHelp("route", "peer", peerName)
				} else {
					showDeleteGroupSubOptionValues(args[3], peer)
				}
			case "session":
				if len(args) == 3 {
					showDeleteGroupHelp("session", "peer", peerName)
				} else {
					showDeleteGroupSubOptionValues(args[3], peer)
				}
			case "limit":
				if len(args) == 3 {
					showDeleteGroupHelp("limit", "peer", peerName)
				} else {
					showDeleteGroupSubOptionValues(args[3], peer)
				}
			case "capability":
				if len(args) == 3 {
					showDeleteGroupHelp("capability", "peer", peerName)
				} else {
					showDeleteGroupSubOptionValues(args[3], peer)
				}
			case "security":
				if len(args) == 3 {
					showDeleteGroupHelp("security", "peer", peerName)
				} else {
					showDeleteGroupSubOptionValues(args[3], peer)
				}
			case "role":
				if len(args) == 3 {
					showDeleteGroupHelp("role", "peer", peerName)
				} else {
					showDeleteGroupSubOptionValues(args[3], peer)
				}
			case "hook":
				if len(args) == 3 {
					showDeleteGroupHelp("hook", "peer", peerName)
				} else {
					showDeleteGroupSubOptionValues(args[3], peer)
				}
			default:
				showDeleteGroupHelp(args[2], "peer", peerName)
			}
		}

	case "system":
		if len(args) == 1 {
			fmt.Println("  kernel                                  Delete kernel configuration")
			fmt.Println("  mrt                                     Delete MRT configuration")
			fmt.Println("  optimizer                               Delete optimizer configuration")
			return
		}
		if len(args) >= 2 {
			switch args[1] {
			case "kernel":
				showDeleteBGPKernelHelp(args[2:])
			case "optimizer":
				showDeleteBGPOptimizerHelp(args[2:])
			case "mrt":
				if bgpConfig != nil && bgpConfig.Global.MRT != nil && len(bgpConfig.Global.MRT) > 0 {
					fmt.Println("  Configured MRT names:")
					for name := range bgpConfig.Global.MRT {
						fmt.Printf("    %s\n", name)
					}
				} else {
					fmt.Println("  <NAME>                                  MRT config name")
				}
			}
		}

	case "prefixes":
		if bgpConfig != nil && len(bgpConfig.Global.Prefixes) > 0 {
			for _, v := range bgpConfig.Global.Prefixes {
				fmt.Printf("  %s\n", v)
			}
		} else {
			fmt.Println("  <CIDR>                                  Prefix to remove")
		}

	case "local-communities":
		if bgpConfig != nil && len(bgpConfig.Global.LocalCommunities) > 0 {
			for _, v := range bgpConfig.Global.LocalCommunities {
				fmt.Printf("  %s\n", v)
			}
		} else {
			fmt.Println("  <TAG>                                   Community to remove")
		}

	case "origin-communities":
		if bgpConfig != nil && len(bgpConfig.Global.OriginCommunities) > 0 {
			for _, v := range bgpConfig.Global.OriginCommunities {
				fmt.Printf("  %s\n", v)
			}
		} else {
			fmt.Println("  <TAG>                                   Community to remove")
		}

	case "blocklist":
		if bgpConfig != nil && len(bgpConfig.Global.Blocklist) > 0 {
			for _, v := range bgpConfig.Global.Blocklist {
				fmt.Printf("  %s\n", v)
			}
		} else {
			fmt.Println("  <STR>                                   Entry to remove")
		}

	case "blocklist-urls":
		if bgpConfig != nil && len(bgpConfig.Global.BlocklistURLs) > 0 {
			for _, v := range bgpConfig.Global.BlocklistURLs {
				fmt.Printf("  %s\n", v)
			}
		} else {
			fmt.Println("  <URL>                                   URL to remove")
		}

	case "blocklist-files":
		if bgpConfig != nil && len(bgpConfig.Global.BlocklistFiles) > 0 {
			for _, v := range bgpConfig.Global.BlocklistFiles {
				fmt.Printf("  %s\n", v)
			}
		} else {
			fmt.Println("  <PATH>                                  Path to remove")
		}

	case "bogon-asns":
		if bgpConfig != nil && len(bgpConfig.Global.BogonASNs) > 0 {
			for _, v := range bgpConfig.Global.BogonASNs {
				fmt.Printf("  %s\n", v)
			}
		} else {
			fmt.Println("  <ASN>                                   ASN to remove")
		}

	case "transit-asns":
		if bgpConfig != nil && len(bgpConfig.Global.TransitASNs) > 0 {
			for _, v := range bgpConfig.Global.TransitASNs {
				fmt.Printf("  %d\n", v)
			}
		} else {
			fmt.Println("  <ASN>                                   ASN to remove")
		}

	case "bogons4":
		if bgpConfig != nil && len(bgpConfig.Global.Bogons4) > 0 {
			for _, v := range bgpConfig.Global.Bogons4 {
				fmt.Printf("  %s\n", v)
			}
		} else {
			fmt.Println("  <CIDR>                                  Prefix to remove")
		}

	case "bogons6":
		if bgpConfig != nil && len(bgpConfig.Global.Bogons6) > 0 {
			for _, v := range bgpConfig.Global.Bogons6 {
				fmt.Printf("  %s\n", v)
			}
		} else {
			fmt.Println("  <CIDR>                                  Prefix to remove")
		}

	case "prefix-communities":
		if bgpConfig != nil && len(bgpConfig.Global.PrefixCommunities) > 0 {
			for k := range bgpConfig.Global.PrefixCommunities {
				fmt.Printf("  %s\n", k)
			}
		} else {
			fmt.Println("  <CIDR>                                  Prefix key to remove")
		}

	case "authorized-providers":
		if bgpConfig != nil && len(bgpConfig.Global.AuthorizedProviders) > 0 {
			for k := range bgpConfig.Global.AuthorizedProviders {
				fmt.Printf("  %s\n", k)
			}
		} else {
			fmt.Println("  <ASN>                                   Origin ASN to remove")
		}

	case "asn":
		if bgpConfig != nil && bgpConfig.Global.ASN > 0 {
			fmt.Printf("  %d                        Current ASN\n", bgpConfig.Global.ASN)
		}
		fmt.Println("  <cr>")

	case "router-id":
		if bgpConfig != nil && bgpConfig.Global.RouterID != "" {
			fmt.Printf("  %s                   Current Router ID\n", bgpConfig.Global.RouterID)
		}
		fmt.Println("  <cr>")

	default:
		fmt.Println("  <cr>")
	}
}

func lookupBGPEntity(entityType, entityName string) *BGPPeer {
	if bgpConfig == nil {
		return nil
	}
	if entityType == "peer" {
		if p, ok := bgpConfig.Peers[entityName]; ok {
			return p
		}
	} else if entityType == "policy" {
		if p, ok := bgpConfig.Templates[entityName]; ok {
			return p
		}
	}
	return nil
}

func showDeleteGroupSubOptionValues(subOption string, entity *BGPPeer) {
	if entity == nil {
		fmt.Println("  <cr>")
		return
	}
	switch subOption {
	case "add-on-import":
		if len(entity.AddOnImport) > 0 {
			for _, v := range entity.AddOnImport {
				fmt.Printf("  %s\n", v)
			}
		} else {
			fmt.Println("  <TAG>                                   Community to remove")
		}
	case "add-on-export":
		if len(entity.AddOnExport) > 0 {
			for _, v := range entity.AddOnExport {
				fmt.Printf("  %s\n", v)
			}
		} else {
			fmt.Println("  <TAG>                                   Community to remove")
		}
	case "announce":
		if len(entity.Announce) > 0 {
			for _, v := range entity.Announce {
				fmt.Printf("  %s\n", v)
			}
		} else {
			fmt.Println("  <TAG>                                   Community to remove")
		}
	case "remove-communities":
		if len(entity.RemoveCommunities) > 0 {
			for _, v := range entity.RemoveCommunities {
				fmt.Printf("  %s\n", v)
			}
		} else {
			fmt.Println("  <TAG>                                   Community to remove")
		}
	case "prefix-communities":
		if len(entity.PrefixCommunities) > 0 {
			for k := range entity.PrefixCommunities {
				fmt.Printf("  %s\n", k)
			}
		} else {
			fmt.Println("  <CIDR>                                  Prefix to remove")
		}
	case "community-prefs":
		fmt.Println("  <TAG>                                   Community to remove")
		if len(entity.CommunityPrefs) > 0 {
			for k, v := range entity.CommunityPrefs {
				fmt.Printf("      %s %d\n", k, v)
			}
		}
	case "dont-announce":
		if len(entity.DontAnnounce) > 0 {
			for _, v := range entity.DontAnnounce {
				fmt.Printf("  %s\n", v)
			}
		} else {
			fmt.Println("  <CIDR>                                  Prefix to remove")
		}
	case "only-announce":
		if len(entity.OnlyAnnounce) > 0 {
			for _, v := range entity.OnlyAnnounce {
				fmt.Printf("  %s\n", v)
			}
		} else {
			fmt.Println("  <CIDR>                                  Prefix to remove")
		}
	case "dont-receive":
		if len(entity.DontReceive) > 0 {
			for _, v := range entity.DontReceive {
				fmt.Printf("  %s\n", v)
			}
		} else {
			fmt.Println("  <CIDR>                                  Prefix to remove")
		}
	case "only-receive":
		if len(entity.OnlyReceive) > 0 {
			for _, v := range entity.OnlyReceive {
				fmt.Printf("  %s\n", v)
			}
		} else {
			fmt.Println("  <CIDR>                                  Prefix to remove")
		}
	case "prefixes":
		if len(entity.Prefixes) > 0 {
			for _, v := range entity.Prefixes {
				fmt.Printf("  %s\n", v)
			}
		} else {
			fmt.Println("  <CIDR>                                  Prefix to remove")
		}
	case "as-set-members":
		if len(entity.ASSetMembers) > 0 {
			for _, v := range entity.ASSetMembers {
				fmt.Printf("  %d\n", v)
			}
		} else {
			fmt.Println("  <ASN>                                   ASN to remove")
		}
	case "as-prefs":
		fmt.Println("  <ASN>                                   ASN to remove")
		if len(entity.ASPrefs) > 0 {
			for asn, pref := range entity.ASPrefs {
				fmt.Printf("      %d %d\n", asn, pref)
			}
		}
	case "prepend-path":
		if len(entity.PrependPath) > 0 {
			for _, v := range entity.PrependPath {
				fmt.Printf("  %d\n", v)
			}
		} else {
			fmt.Println("  <ASN>                                   ASN to remove")
		}
	case "transit-lock":
		if len(entity.TransitLock) > 0 {
			for _, v := range entity.TransitLock {
				fmt.Printf("  %s\n", v)
			}
		} else {
			fmt.Println("  <STR>                                   Entry to remove")
		}
	default:
		fmt.Println("  <cr>")
	}
}

func showDeleteValuesHelp(placeholder, description string, values []string) {
	fmt.Println("  <cr>                                    Remove every entry")
	fmt.Printf("  %-40s%s\n", placeholder, description)
	for _, value := range values {
		fmt.Printf("      %s\n", value)
	}
}

func showDeleteBGPKernelHelp(args []string) {
	if len(args) == 0 {
		fmt.Println("  accept4                                 Remove IPv4 kernel import protocol")
		fmt.Println("  accept6                                 Remove IPv6 kernel import protocol")
		fmt.Println("  export                                  Remove export setting")
		fmt.Println("  learn                                   Remove learn setting")
		fmt.Println("  reject-connected                        Remove reject-connected setting")
		fmt.Println("  reject4                                 Remove IPv4 kernel reject protocol")
		fmt.Println("  reject6                                 Remove IPv6 kernel reject protocol")
		fmt.Println("  scan-time                               Remove kernel scan time")
		fmt.Println("  srd-communities                         Remove SRD community")
		fmt.Println("  statics                                 Remove static route")
		fmt.Println("  table                                   Remove kernel table")
		return
	}

	kernel := &BGPKernel{}
	if bgpConfig != nil && bgpConfig.Global.Kernel != nil {
		kernel = bgpConfig.Global.Kernel
	}

	switch args[0] {
	case "statics":
		var routes []string
		for prefix, gateway := range kernel.Statics {
			routes = append(routes, prefix+" "+gateway)
		}
		sort.Strings(routes)
		showDeleteValuesHelp("<A.B.C.D/M>", "Static route to remove", routes)
	case "accept4":
		showDeleteValuesHelp("<PROTO>", "Protocol to remove", kernel.Accept4)
	case "accept6":
		showDeleteValuesHelp("<PROTO>", "Protocol to remove", kernel.Accept6)
	case "reject4":
		showDeleteValuesHelp("<PROTO>", "Protocol to remove", kernel.Reject4)
	case "reject6":
		showDeleteValuesHelp("<PROTO>", "Protocol to remove", kernel.Reject6)
	case "srd-communities":
		showDeleteValuesHelp("<TAG>", "Community to remove", kernel.SRDCommunities)
	case "export", "learn", "reject-connected", "scan-time", "table":
		fmt.Println("  <cr>")
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
	}
}

func showDeleteBGPOptimizerHelp(args []string) {
	if len(args) == 0 {
		fmt.Println("  cache-size                              Remove cache size")
		fmt.Println("  exit-on-cache-full                      Remove exit-on-cache-full setting")
		fmt.Println("  latency-threshold                       Remove latency threshold")
		fmt.Println("  modifier                                Remove local preference modifier")
		fmt.Println("  packet-loss-threshold                   Remove packet loss threshold")
		fmt.Println("  probe-count                             Remove probe count")
		fmt.Println("  probe-interval                          Remove probe interval")
		fmt.Println("  probe-timeout                           Remove probe timeout")
		fmt.Println("  probe-udp                               Remove probe-udp setting")
		fmt.Println("  targets                                 Remove probe target")
		return
	}

	switch args[0] {
	case "targets":
		var targets []string
		if bgpConfig != nil && bgpConfig.Global.Optimizer != nil {
			targets = bgpConfig.Global.Optimizer.Targets
		}
		showDeleteValuesHelp("<IP>", "Target to remove", targets)
	case "cache-size", "exit-on-cache-full", "latency-threshold", "modifier", "packet-loss-threshold",
		"probe-count", "probe-interval", "probe-timeout", "probe-udp":
		fmt.Println("  <cr>")
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
	}
}

func showDeleteGroupHelp(group, entityType, entityName string) {
	switch group {
	case "session":
		showDeletePeerSessionHelp(entityType, entityName)
	case "route":
		showDeletePeerRouteHelp(entityType, entityName)
	case "filter":
		showDeletePeerFilterHelp(entityType, entityName)
	case "community":
		showDeletePeerCommunityHelp(entityType, entityName)
	case "limit":
		showDeletePeerLimitHelp()
	case "capability":
		showDeletePeerCapabilityHelp()
	case "security":
		showDeletePeerSecurityHelp()
	case "role":
		showDeletePeerRoleHelp()
	case "hook":
		showDeletePeerHookHelp(entityType, entityName)
	default:
		fmt.Println("  <cr>")
	}
}

func showDeletePeerSessionHelp(entityType, entityName string) {
	peer := lookupBGPEntity(entityType, entityName)
	fmt.Println("  bfd                                     Remove BFD configuration")
	fmt.Println("  direct                                  Remove direct neighbor flag")
	if peer != nil && peer.Listen4 != "" {
		fmt.Printf("  listen4                     Remove IPv4 listen address (%s)\n", peer.Listen4)
	} else {
		fmt.Println("  listen4                                 Remove IPv4 listen address")
	}
	if peer != nil && peer.Listen6 != "" {
		fmt.Printf("  listen6                     Remove IPv6 listen address (%s)\n", peer.Listen6)
	} else {
		fmt.Println("  listen6                                 Remove IPv6 listen address")
	}
	fmt.Println("  local-port                              Remove local TCP port")
	fmt.Println("  multihop                                Remove multihop configuration")
	fmt.Println("  neighbor-port                           Remove neighbor TCP port")
	fmt.Println("  passive                                 Remove passive mode")
	if peer != nil && peer.Password != "" {
		fmt.Println("  password                                Remove BGP MD5 password (configured)")
	} else {
		fmt.Println("  password                                Remove BGP MD5 password")
	}
	if peer != nil && peer.SessionGlobal != "" {
		fmt.Printf("  session-global              Remove session global config (%s)\n", peer.SessionGlobal)
	} else {
		fmt.Println("  session-global                          Remove session global config")
	}
}

func showDeletePeerRouteHelp(entityType, entityName string) {
	peer := lookupBGPEntity(entityType, entityName)
	fmt.Println("  allow-local-as                          Remove allow-local-as flag")
	fmt.Println("  announce-all                            Remove announce-all flag")
	fmt.Println("  announce-default                        Remove announce-default flag")
	fmt.Println("  announce-originated                     Remove announce-originated flag")
	if peer != nil && len(peer.ASPrefs) > 0 {
		fmt.Println("  as-prefs                                Remove specific AS preference")
		for asn, pref := range peer.ASPrefs {
			fmt.Printf("    %d (pref: %d)\n", asn, pref)
		}
	} else {
		fmt.Println("  as-prefs <ASN>                          Remove specific AS preference")
	}
	fmt.Println("  clear-path                              Remove clear-path flag")
	fmt.Println("  default-local-pref                      Remove default local pref value")
	fmt.Println("  export-next-hop                         Remove export next-hop rewrite")
	fmt.Println("  import-next-hop                         Remove import next-hop rewrite")
	fmt.Println("  local-pref                              Remove local preference")
	fmt.Println("  local-pref4                             Remove IPv4 local preference")
	fmt.Println("  local-pref6                             Remove IPv6 local preference")
	fmt.Println("  next-hop-self                           Remove next-hop-self flag")
	fmt.Println("  next-hop-self-ebgp                      Remove next-hop-self-ebgp flag")
	fmt.Println("  next-hop-self-ibgp                      Remove next-hop-self-ibgp flag")
	fmt.Println("  prefer-older-routes                     Remove prefer-older-routes flag")
	if peer != nil && len(peer.PrependPath) > 0 {
		fmt.Println("  prepend-path                            Remove specific ASN from prepend path")
		for _, asn := range peer.PrependPath {
			fmt.Printf("    %d\n", asn)
		}
	} else {
		fmt.Println("  prepend-path <ASN>                      Remove specific ASN from prepend path")
	}
	fmt.Println("  prepends                                Remove prepend count")
	fmt.Println("  remove-private-asns                     Remove remove-private-asns flag")
	fmt.Println("  set-local-pref                          Remove set-local-pref flag")
	if peer != nil && len(peer.TransitLock) > 0 {
		fmt.Println("  transit-lock                            Remove specific transit lock entry")
		for _, v := range peer.TransitLock {
			fmt.Printf("    %s\n", v)
		}
	} else {
		fmt.Println("  transit-lock <STR>                      Remove specific transit lock entry")
	}
}

func showDeletePeerFilterHelp(entityType, entityName string) {
	peer := lookupBGPEntity(entityType, entityName)
	fmt.Println("  as-set                                  Remove AS set")
	if peer != nil && len(peer.ASSetMembers) > 0 {
		fmt.Println("  as-set-members                          Remove specific AS set member")
		for _, asn := range peer.ASSetMembers {
			fmt.Printf("    %d\n", asn)
		}
	} else {
		fmt.Println("  as-set-members <ASN>                    Remove specific AS set member")
	}
	if peer != nil && len(peer.DontAnnounce) > 0 {
		fmt.Println("  dont-announce                           Remove specific dont-announce prefix")
		for _, v := range peer.DontAnnounce {
			fmt.Printf("    %s\n", v)
		}
	} else {
		fmt.Println("  dont-announce <CIDR>                    Remove specific dont-announce prefix")
	}
	if peer != nil && len(peer.DontReceive) > 0 {
		fmt.Println("  dont-receive                            Remove specific dont-receive prefix")
		for _, v := range peer.DontReceive {
			fmt.Printf("    %s\n", v)
		}
	} else {
		fmt.Println("  dont-receive <CIDR>                     Remove specific dont-receive prefix")
	}
	fmt.Println("  filter-as-set                           Remove filter-as-set flag")
	fmt.Println("  filter-aspa                             Remove filter-aspa flag")
	fmt.Println("  filter-blocklist                        Remove filter-blocklist flag")
	fmt.Println("  filter-bogon-asns                       Remove filter-bogon-asns flag")
	fmt.Println("  filter-bogon-routes                     Remove filter-bogon-routes flag")
	fmt.Println("  filter-irr                              Remove filter-irr flag")
	fmt.Println("  filter-max-prefix                       Remove filter-max-prefix flag")
	fmt.Println("  filter-never-via-route-servers          Remove filter-never-via-route-servers flag")
	fmt.Println("  filter-prefix-length                    Remove filter-prefix-length flag")
	fmt.Println("  filter-rpki                             Remove filter-rpki flag")
	fmt.Println("  filter-transit-asns                     Remove filter-transit-asns flag")
	fmt.Println("  irr-accept-child-prefixes               Remove irr-accept-child-prefixes flag")
	if peer != nil && len(peer.OnlyAnnounce) > 0 {
		fmt.Println("  only-announce                           Remove specific only-announce prefix")
		for _, v := range peer.OnlyAnnounce {
			fmt.Printf("    %s\n", v)
		}
	} else {
		fmt.Println("  only-announce <CIDR>                    Remove specific only-announce prefix")
	}
	if peer != nil && len(peer.OnlyReceive) > 0 {
		fmt.Println("  only-receive                            Remove specific only-receive prefix")
		for _, v := range peer.OnlyReceive {
			fmt.Printf("    %s\n", v)
		}
	} else {
		fmt.Println("  only-receive <CIDR>                     Remove specific only-receive prefix")
	}
	if peer != nil && len(peer.Prefixes) > 0 {
		fmt.Println("  prefixes                                Remove specific accepted prefix")
		for _, v := range peer.Prefixes {
			fmt.Printf("    %s\n", v)
		}
	} else {
		fmt.Println("  prefixes <CIDR>                         Remove specific accepted prefix")
	}
	fmt.Println("  strict-rpki                             Remove strict-rpki flag")
}

func showDeletePeerCommunityHelp(entityType, entityName string) {
	peer := lookupBGPEntity(entityType, entityName)
	if peer != nil && len(peer.AddOnExport) > 0 {
		fmt.Println("  add-on-export                           Remove specific export community")
		for _, v := range peer.AddOnExport {
			fmt.Printf("    %s\n", v)
		}
	} else {
		fmt.Println("  add-on-export <TAG>                     Remove specific export community")
	}
	if peer != nil && len(peer.AddOnImport) > 0 {
		fmt.Println("  add-on-import                           Remove specific import community")
		for _, v := range peer.AddOnImport {
			fmt.Printf("    %s\n", v)
		}
	} else {
		fmt.Println("  add-on-import <TAG>                     Remove specific import community")
	}
	fmt.Println("  allow-blackhole-community               Remove allow-blackhole-community flag")
	if peer != nil && len(peer.Announce) > 0 {
		fmt.Println("  announce                                Remove specific announce community")
		for _, v := range peer.Announce {
			fmt.Printf("    %s\n", v)
		}
	} else {
		fmt.Println("  announce <TAG>                          Remove specific announce community")
	}
	fmt.Println("  blackhole-in                            Remove blackhole-in flag")
	fmt.Println("  blackhole-out                           Remove blackhole-out flag")
	if peer != nil && len(peer.CommunityPrefs) > 0 {
		fmt.Println("  community-prefs                         Remove specific community preference")
		for k, v := range peer.CommunityPrefs {
			fmt.Printf("    %s (pref: %d)\n", k, v)
		}
	} else {
		fmt.Println("  community-prefs <TAG>                   Remove specific community preference")
	}
	fmt.Println("  interpret-communities                   Remove interpret-communities flag")
	if peer != nil && len(peer.PrefixCommunities) > 0 {
		fmt.Println("  prefix-communities                      Remove specific prefix community")
		for k := range peer.PrefixCommunities {
			fmt.Printf("    %s\n", k)
		}
	} else {
		fmt.Println("  prefix-communities <CIDR>               Remove specific prefix community")
	}
	fmt.Println("  remove-all-communities                  Remove remove-all-communities value")
	if peer != nil && len(peer.RemoveCommunities) > 0 {
		fmt.Println("  remove-communities                      Remove specific community from removal list")
		for _, v := range peer.RemoveCommunities {
			fmt.Printf("    %s\n", v)
		}
	} else {
		fmt.Println("  remove-communities <TAG>                Remove specific community from removal list")
	}
}

func showDeletePeerLimitHelp() {
	fmt.Println("  auto-as-set                             Remove auto-as-set flag")
	fmt.Println("  auto-as-set-members                     Remove auto-as-set-members flag")
	fmt.Println("  auto-import-limits                      Remove auto-import-limits flag")
	fmt.Println("  export-limit4                           Remove IPv4 export limit")
	fmt.Println("  export-limit6                           Remove IPv6 export limit")
	fmt.Println("  export-limit-violation                  Remove export limit violation action")
	fmt.Println("  import-limit4                           Remove IPv4 import limit")
	fmt.Println("  import-limit6                           Remove IPv6 import limit")
	fmt.Println("  import-limit-violation                  Remove import limit violation action")
	fmt.Println("  receive-limit4                          Remove IPv4 receive limit")
	fmt.Println("  receive-limit6                          Remove IPv6 receive limit")
	fmt.Println("  receive-limit-violation                 Remove receive limit violation action")
}

func showDeletePeerCapabilityHelp() {
	fmt.Println("  add-path-rx                             Remove add-path-rx flag")
	fmt.Println("  add-path-tx                             Remove add-path-tx flag")
	fmt.Println("  advertise-hostname                      Remove advertise-hostname flag")
	fmt.Println("  disable-after-error                     Remove disable-after-error flag")
	fmt.Println("  honor-graceful-shutdown                 Remove honor-graceful-shutdown flag")
	fmt.Println("  mp-unicast-46                           Remove mp-unicast-46 flag")
}

func showDeletePeerSecurityHelp() {
	fmt.Println("  enforce-first-as                        Remove enforce-first-as flag")
	fmt.Println("  enforce-peer-nexthop                    Remove enforce-peer-nexthop flag")
	fmt.Println("  force-peer-nexthop                      Remove force-peer-nexthop flag")
	fmt.Println("  ttl-security                            Remove TTL security flag")
}

func showDeletePeerRoleHelp() {
	fmt.Println("  confederation-member                    Remove confederation member flag")
	fmt.Println("  require-roles                           Remove require-roles flag")
	fmt.Println("  role                                    Remove BGP role")
	fmt.Println("  route-reflector                         Remove route reflector flag")
	fmt.Println("  route-server                            Remove route server flag")
}

func showDeletePeerHookHelp(entityType, entityName string) {
	peer := lookupBGPEntity(entityType, entityName)
	if peer != nil && peer.PostImportFilter != "" {
		fmt.Printf("  post-import-filter          Remove post-import-filter hook (%s)\n", peer.PostImportFilter)
	} else {
		fmt.Println("  post-import-filter                      Remove post-import-filter hook")
	}
	if peer != nil && peer.PreExport != "" {
		fmt.Printf("  pre-export                  Remove pre-export hook (%s)\n", peer.PreExport)
	} else {
		fmt.Println("  pre-export                              Remove pre-export hook")
	}
	if peer != nil && peer.PreExportFinal != "" {
		fmt.Printf("  pre-export-final            Remove pre-export-final hook (%s)\n", peer.PreExportFinal)
	} else {
		fmt.Println("  pre-export-final                        Remove pre-export-final hook")
	}
	if peer != nil && peer.PreImportAccept != "" {
		fmt.Printf("  pre-import-accept           Remove pre-import-accept hook (%s)\n", peer.PreImportAccept)
	} else {
		fmt.Println("  pre-import-accept                       Remove pre-import-accept hook")
	}
	if peer != nil && peer.PreImportFilter != "" {
		fmt.Printf("  pre-import-filter           Remove pre-import-filter hook (%s)\n", peer.PreImportFilter)
	} else {
		fmt.Println("  pre-import-filter                       Remove pre-import-filter hook")
	}
	if peer != nil && peer.SessionGlobal != "" {
		fmt.Printf("  session-global              Remove session-global hook (%s)\n", peer.SessionGlobal)
	} else {
		fmt.Println("  session-global                          Remove session-global hook")
	}
}

func bgpOptionArity(listing func([]string), option string) (int, bool) {
	previous := suppressPager
	suppressPager = true
	output := captureOutput(func() { listing(nil) })
	suppressPager = previous

	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != option {
			continue
		}

		arity := 0
		for _, field := range fields[1:] {
			if !strings.HasPrefix(field, "<") || !strings.HasSuffix(field, ">") {
				break
			}
			arity++
		}

		return arity, true
	}

	return 0, false
}

func bgpSubHelpComplete(listing func([]string), args []string) bool {
	if len(args) < 2 {
		return false
	}

	arity, found := bgpOptionArity(listing, args[0])
	if !found {
		return false
	}

	if arity == 0 {
		return true
	}

	return len(args)-1 >= arity
}
