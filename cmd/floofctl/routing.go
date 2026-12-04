/*
 * FloofOS - Fast Line-rate Offload On Fabric Operating System
 * Copyright (C) 2025 FloofOS Networks <dev@floofos.io>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License.
 */

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/floof-os/floofos-cli/internal/config"
	"github.com/floof-os/floofos-cli/internal/routing"
)

func init() {
	config.AddRules(routing.Rules())
}

var (
	routingStatementsFile = "/etc/floofctl/routing.conf"
	pathvectorFile        = "/etc/pathvector.yml"
	ospfConfigFile        = "/etc/bird/manual-floofos-ospf.conf"
	routingScratchDir     = "/var/lib/floofctl/scratch"
	linuxInterfaceDir     = "/sys/class/net"
	pathvectorBinary      = "pathvector"
	birdBinary            = "/usr/sbin/bird"
	routingRegenerate     = false
)

func isRoutingNamespace(word string) bool {
	return word == "protocols" || word == "routing-options"
}

func readRoutingStatements() []string {
	data, err := os.ReadFile(routingStatementsFile)
	if err != nil {
		return nil
	}

	var statements []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			statements = append(statements, line)
		}
	}
	return statements
}

func writeFileAtomic(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	temporary := path + ".tmp"
	if err := os.WriteFile(temporary, []byte(content), 0644); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

func writeRoutingStatements(statements []string) error {
	if len(statements) == 0 {
		if err := os.Remove(routingStatementsFile); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	content := "# Managed by floofctl, change it with set/delete in configuration mode\n" +
		strings.Join(statements, "\n") + "\n"
	return writeFileAtomic(routingStatementsFile, content)
}

func routingSubset(statements []string) []string {
	var subset []string
	for _, statement := range statements {
		if routing.IsRoutingStatement(statement) {
			subset = append(subset, statement)
		}
	}
	return routing.Order(subset)
}

func routingExisting() []string {
	if configSession.Open() {
		return configSession.Candidate()
	}
	return readRoutingStatements()
}

func statementHostname(statements []string) string {
	for index := len(statements) - 1; index >= 0; index-- {
		tokens := config.Tokenize(statements[index])
		if len(tokens) == 3 && tokens[0] == "set" && tokens[1] == "hostname" {
			return tokens[2]
		}
	}
	if data, err := os.ReadFile(hostnameFile); err == nil {
		return strings.TrimSpace(string(data))
	}
	return ""
}

func dataplaneInterfaces() []string {
	entries, err := os.ReadDir(linuxInterfaceDir)
	if err != nil {
		return nil
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	return names
}

func stageRoutingStatement(line string) {
	parsed, err := routing.Parse(line)
	if err != nil {
		fmt.Println(err)
		return
	}

	statement := parsed.String()
	if parsed.Verb == "delete" {
		before := configSession.Candidate()
		if len(config.Remove(before, statement)) == len(before) {
			fmt.Println("warning: statement not found")
			return
		}
	}

	configSession.Stage(statement)
	hasUnsavedChanges = configSession.Count() > 0
}

type routingPlan struct {
	statements []string
	config     *routing.Config
	rendered   *routing.Rendered
}

func planRouting(statements []string) (*routingPlan, []string) {
	subset := routingSubset(statements)

	built, errors := routing.Build(subset, statementHostname(statements))
	if len(errors) > 0 {
		var messages []string
		for _, err := range errors {
			messages = append(messages, err.Error())
		}
		return nil, messages
	}

	rendered, err := routing.Render(built)
	if err != nil {
		return nil, []string{"rendering pathvector.yml: " + err.Error()}
	}

	return &routingPlan{statements: subset, config: built, rendered: rendered}, nil
}

func fileContent(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(data)
}

func routingPending(statements []string) bool {
	plan, errors := planRouting(statements)
	if len(errors) > 0 {
		return true
	}

	if routingRegenerate || strings.Join(plan.statements, "\n") != strings.Join(readRoutingStatements(), "\n") {
		return true
	}

	return len(plan.statements) > 0 &&
		(plan.rendered.Pathvector != fileContent(pathvectorFile) || plan.rendered.OSPF != fileContent(ospfConfigFile))
}

func checkRouting(statements []string, checkOnly bool) bool {
	plan, errors := planRouting(statements)
	for _, message := range errors {
		fmt.Printf("error: %s\n", message)
	}
	if len(errors) > 0 {
		return false
	}

	report := plan.config.Check(dataplaneInterfaces())
	for _, message := range report.Warnings {
		fmt.Printf("warning: %s\n", message)
	}
	for _, message := range report.Errors {
		fmt.Printf("error: %s\n", message)
	}
	if len(report.Errors) > 0 {
		return false
	}

	return dryRunRouting(plan, checkOnly)
}

func needsLookups(plan *routingPlan) bool {
	for _, statement := range plan.statements {
		for _, option := range []string{
			" import limit auto-peeringdb enable",
			" import as-set auto-peeringdb enable",
			" import filter irr enable",
			" import as-set auto-members enable",
			" import filter never-via-route-servers ",
		} {
			if strings.Contains(statement+" ", option) {
				return true
			}
		}
	}
	return false
}

func dryRunRouting(plan *routingPlan, checkOnly bool) bool {
	birdDirectory := filepath.Join(routingScratchDir, "bird")
	cacheDirectory := filepath.Join(routingScratchDir, "cache")
	os.RemoveAll(routingScratchDir)
	for _, directory := range []string{birdDirectory, cacheDirectory} {
		if err := os.MkdirAll(directory, 0755); err != nil {
			fmt.Printf("error: cannot prepare %s: %v\n", directory, err)
			return false
		}
	}

	if plan.rendered.OSPF != "" {
		if err := os.WriteFile(filepath.Join(birdDirectory, filepath.Base(ospfConfigFile)), []byte(plan.rendered.OSPF), 0644); err != nil {
			fmt.Printf("error: cannot write the OSPF check file: %v\n", err)
			return false
		}
	}

	scratchConfig := filepath.Join(routingScratchDir, "pathvector.yml")
	content := plan.rendered.Pathvector +
		"bird-directory: " + birdDirectory + "/\n" +
		"cache-directory: " + cacheDirectory + "/\n"
	if err := os.WriteFile(scratchConfig, []byte(content), 0644); err != nil {
		fmt.Printf("error: cannot write the Pathvector check file: %v\n", err)
		return false
	}

	if needsLookups(plan) {
		fmt.Println("querying PeeringDB/IRR...")
	}

	output, err := exec.Command(pathvectorBinary, "generate", "--dry-run", "-c", scratchConfig).CombinedOutput()
	if err != nil {
		fmt.Println("error: the routing configuration was rejected by Pathvector/BIRD")
		reportPathvectorOutput(string(output), cacheDirectory)
		return false
	}

	if checkOnly {
		reportBIRDWarnings(plan.config, cacheDirectory)
	}
	return true
}

var (
	birdWarning    = regexp.MustCompile(`^bird: (\S+\.conf):(\d+):\d+: (.+)$`)
	birdInstanceID = regexp.MustCompile(`^Instance ID (\d+) from unassigned/private range$`)
	birdWarnings   = map[string]string{
		"Extended messages required but not enabled":                  "capability require-extended-messages needs capability extended-messages enable",
		"Enhanced refresh required but disabled":                      "capability require-enhanced-route-refresh needs capability enhanced-route-refresh enable",
		"AS4 support required but disabled":                           "capability require-as4 needs capability as4 enable",
		"Graceful restart required but not enabled":                   "capability require-graceful-restart needs capability graceful-restart enable",
		"Long-lived graceful restart required but not enabled":        "capability require-long-lived-graceful-restart needs capability long-lived-graceful-restart enable",
		"Authentication and password options should be used together": "authentication and key only work together, set both or neither",
	}
)

func reportBIRDWarnings(built *routing.Config, cacheDirectory string) {
	command := exec.Command(birdBinary, "-p", "-c", "bird.conf")
	command.Dir = cacheDirectory
	output, _ := command.CombinedOutput()

	printed := map[string]bool{}
	for _, line := range strings.Split(string(output), "\n") {
		match := birdWarning.FindStringSubmatch(strings.TrimSpace(line))
		if match == nil || strings.HasPrefix(match[3], "Inferring function") || strings.HasPrefix(match[3], "Hello or poll interval") {
			continue
		}

		message := match[3]
		if text, found := birdWarnings[message]; found {
			message = text
		} else if id := birdInstanceID.FindStringSubmatch(message); id != nil {
			message = "instance-id " + id[1] + " is in the unassigned/private range (128-255)"
		}

		number, _ := strconv.Atoi(match[2])
		warning := fmt.Sprintf("warning: %s: %s", birdWarningContext(built, match[1], number, cacheDirectory), message)
		if !printed[warning] {
			printed[warning] = true
			fmt.Println(warning)
		}
	}
}

func birdWarningContext(built *routing.Config, file string, number int, cacheDirectory string) string {
	name := filepath.Base(file)
	if strings.HasPrefix(name, "AS") {
		_, protocol, _ := strings.Cut(strings.TrimSuffix(name, ".conf"), "_")
		for _, peer := range built.PeerNames() {
			if routing.Sanitize(peer) == protocol {
				return "protocols bgp peer " + peer
			}
		}
		return "protocols bgp"
	}

	data, err := os.ReadFile(filepath.Join(cacheDirectory, name))
	if err != nil {
		return "routing-options raw-config"
	}
	lines := strings.Split(string(data), "\n")

	var blocks []string
	depth := 0
	for index := number - 2; index >= 0 && index < len(lines); index-- {
		depth += strings.Count(lines[index], "}") - strings.Count(lines[index], "{")
		if depth < 0 {
			blocks = append([]string{strings.TrimSuffix(strings.TrimSpace(lines[index]), "{")}, blocks...)
			depth = 0
		}
	}

	label := "routing-options raw-config"
	for _, block := range blocks {
		fields := strings.Fields(strings.ReplaceAll(block, `"`, ""))
		switch {
		case len(fields) >= 3 && fields[0] == "protocol" && fields[1] == "ospf":
			label = "protocols ospf"
			if fields[2] == "v3" {
				label = "protocols ospfv3"
			}
		case len(fields) >= 3 && fields[0] == "protocol" && fields[2] == "floofos_bfd":
			label = "protocols bfd"
		case len(fields) >= 3 && fields[0] == "protocol" && strings.HasPrefix(fields[2], "floofos_static"):
			label = "routing-options static"
		case len(fields) >= 3 && fields[0] == "protocol" && strings.HasPrefix(fields[2], "floofos_mrt_"):
			label = "routing-options mrt " + strings.TrimPrefix(fields[2], "floofos_mrt_")
		case len(fields) >= 2 && (fields[0] == "area" || fields[0] == "interface"):
			label += " " + fields[0] + " " + fields[1]
		case len(fields) >= 3 && fields[0] == "virtual" && fields[1] == "link":
			label += " virtual-link " + fields[2]
		case len(fields) == 1 && fields[0] == "multihop":
			label += " multihop"
		}
	}
	return label
}

var birdLocation = regexp.MustCompile(`([A-Za-z0-9_./-]+\.conf):(\d+):(\d+)`)

func reportPathvectorOutput(output, cacheDirectory string) {
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.Contains(trimmed, "level=info") || strings.Contains(trimmed, "level=debug") {
			continue
		}
		fmt.Printf("  %s\n", trimmed)
		printBIRDContext(trimmed, cacheDirectory)
	}
}

func printBIRDContext(line, cacheDirectory string) {
	match := birdLocation.FindStringSubmatch(line)
	if match == nil {
		return
	}
	path := match[1]
	if !filepath.IsAbs(path) {
		path = filepath.Join(cacheDirectory, filepath.Base(path))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	number, _ := strconv.Atoi(match[2])
	lines := strings.Split(string(data), "\n")
	if number >= 1 && number <= len(lines) {
		fmt.Printf("  %s:%d: %s\n", filepath.Base(path), number, strings.TrimSpace(lines[number-1]))
	}
}

type savedFile struct {
	path    string
	content string
	existed bool
}

func saveFile(path string) savedFile {
	data, err := os.ReadFile(path)
	if err != nil {
		return savedFile{path: path}
	}
	return savedFile{path: path, content: string(data), existed: true}
}

func (s savedFile) restore() {
	if !s.existed {
		os.Remove(s.path)
		return
	}
	writeFileAtomic(s.path, s.content)
}

func writeOrRemove(path, content string) error {
	if content == "" {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return writeFileAtomic(path, content)
}

func runPathvector() (string, error) {
	output, err := exec.Command(pathvectorBinary, "generate").CombinedOutput()
	return string(output), err
}

func applyRouting(statements []string) bool {
	if !routingPending(statements) {
		return true
	}

	plan, errors := planRouting(statements)
	for _, message := range errors {
		fmt.Printf("error: %s\n", message)
	}
	if len(errors) > 0 {
		return false
	}

	saved := []savedFile{saveFile(ospfConfigFile), saveFile(pathvectorFile)}
	restore := func() {
		for _, file := range saved {
			file.restore()
		}
		runPathvector()
	}

	if err := writeOrRemove(ospfConfigFile, plan.rendered.OSPF); err != nil {
		fmt.Printf("error: cannot write %s: %v\n", ospfConfigFile, err)
		restore()
		return false
	}
	if err := writeFileAtomic(pathvectorFile, plan.rendered.Pathvector); err != nil {
		fmt.Printf("error: cannot write %s: %v\n", pathvectorFile, err)
		restore()
		return false
	}

	if output, err := runPathvector(); err != nil {
		fmt.Println("error: pathvector generate failed, the previous routing configuration was restored")
		reportPathvectorOutput(output, "/var/run/pathvector/cache")
		restore()
		return false
	}

	if err := writeRoutingStatements(plan.statements); err != nil {
		fmt.Printf("error: cannot write %s: %v\n", routingStatementsFile, err)
		return false
	}

	routingRegenerate = false
	return true
}

func routingRunningConfig() string {
	var output strings.Builder
	for _, section := range routing.Sections(readRoutingStatements()) {
		for _, statement := range section {
			output.WriteString(statement + "\n")
		}
		output.WriteString("!\n")
	}
	return output.String()
}

func showRoutingConfiguration(args []string) {
	valid := args[0] == "routing-options" && len(args) == 1 ||
		args[0] == "protocols" && (len(args) == 1 || len(args) == 2 && routingShowProtocol(args[1]))
	if !valid {
		fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
		return
	}

	prefix := "set " + strings.Join(args, " ") + " "

	var lines []string
	for _, statement := range routing.Order(readRoutingStatements()) {
		if strings.HasPrefix(statement+" ", prefix) {
			lines = append(lines, statement)
		}
	}

	if len(lines) == 0 {
		return
	}
	printWithPager(viewableConfiguration(strings.Join(lines, "\n") + "\n"))
}

func showBGPPeerEffective(peer string) {
	statements := routingExisting()

	built, errors := routing.Build(routingSubset(statements), statementHostname(statements))
	if len(errors) > 0 {
		for _, err := range errors {
			fmt.Printf("error: %s\n", err)
		}
		return
	}

	if _, found := built.Peers[peer]; !found {
		fmt.Printf("error: peer %s is not configured\n", peer)
		return
	}

	var output strings.Builder
	title := "\nEffective configuration of peer " + peer
	if group := built.PeerGroup(peer); group != "" {
		title += " (peer-group " + group + ")"
	}
	output.WriteString(title + "\n\n")

	writer := tabwriter.NewWriter(&output, 0, 0, 2, ' ', 0)
	fmt.Fprintln(writer, "KEY\tVALUE\tSOURCE")
	for _, line := range built.EffectiveLines(peer) {
		value := line.Value
		if !isSuperUser() {
			value = strings.TrimPrefix(redactSecrets(line.Key+" "+line.Value), line.Key+" ")
		}
		fmt.Fprintf(writer, "%s\t%s\t%s\n", line.Key, value, line.Source)
	}
	writer.Flush()

	printWithPager(output.String())
}

func routingPeerNames() []string {
	built, _ := routing.Build(routingSubset(routingExisting()), "")
	return built.PeerNames()
}

func runningRoutingConfig() *routing.Config {
	built, _ := routing.Build(readRoutingStatements(), "")
	return built
}
