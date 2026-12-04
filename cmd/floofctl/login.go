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
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/floof-os/floofos-cli/internal/config"
	"github.com/floof-os/floofos-cli/internal/routing"
	"github.com/floof-os/floofos-cli/internal/security"
)

const cliLoginShell = "/usr/local/bin/cli"

var (
	procDirectory       = "/proc"
	passwdFile          = "/etc/passwd"
	sudoersDirectory    = "/etc/sudoers.d"
	usernamePattern     = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	readLoginProtection = security.ReadLoginProtection
)

type loginClass struct {
	name        string
	privilege   UserPrivilege
	description string
}

var loginClasses = []loginClass{
	{"operator", PrivilegeOperator, "Show, ping, traceroute and clear commands"},
	{"read-only", PrivilegeViewer, "Show, ping and traceroute commands"},
	{"super-user", PrivilegeAdmin, "Every command, including configure, system and start shell"},
}

var loginServices = []struct{ name, description string }{
	{"console", "Serial and VGA console"},
	{"ssh", "SSH"},
	{"telnet", "Telnet, the password is sent in clear text"},
}

var defaultLoginServices = []string{"console", "ssh"}

var readOnlyVerbs = map[string]bool{
	"show": true, "ping": true, "traceroute": true, "help": true,
	"exit": true, "quit": true, "q": true, "end": true,
}

func className(privilege UserPrivilege) string {
	switch {
	case privilege >= PrivilegeAdmin:
		return "super-user"
	case privilege >= PrivilegeOperator:
		return "operator"
	}
	return "read-only"
}

func classPrivilege(name string) (UserPrivilege, bool) {
	for _, class := range loginClasses {
		if class.name == name {
			return class.privilege, true
		}
	}
	return 0, false
}

func knownLoginService(name string) bool {
	for _, service := range loginServices {
		if service.name == name {
			return true
		}
	}
	return false
}

func sessionUsername() string {
	if name := os.Getenv("SUDO_USER"); name != "" && os.Geteuid() == 0 {
		return name
	}
	if account, err := user.Current(); err == nil {
		return account.Username
	}
	return ""
}

func processParent(pid int) (int, string) {
	data, err := os.ReadFile(filepath.Join(procDirectory, strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, ""
	}

	text := string(data)
	open, close := strings.IndexByte(text, '('), strings.LastIndexByte(text, ')')
	if open < 0 || close < open {
		return 0, ""
	}

	fields := strings.Fields(text[close+1:])
	if len(fields) < 2 {
		return 0, ""
	}
	parent, _ := strconv.Atoi(fields[1])
	return parent, text[open+1 : close]
}

func loginRemoteHost(pid int) string {
	data, err := os.ReadFile(filepath.Join(procDirectory, strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return ""
	}
	args := strings.Split(strings.TrimRight(string(data), "\x00"), "\x00")
	for index := 0; index+1 < len(args); index++ {
		if args[index] == "-h" {
			return args[index+1]
		}
	}
	return ""
}

func sessionService() (string, string) {
	pid, host := os.Getpid(), ""
	for hops := 0; pid > 1 && hops < 32; hops++ {
		parent, name := processParent(pid)
		switch name {
		case "sshd", "sshd-session":
			return "ssh", ""
		case "telnetd":
			return "telnet", host
		case "login":
			host = loginRemoteHost(pid)
			if address, err := netip.ParseAddr(host); err == nil {
				host = address.Unmap().String()
			}
		}
		pid = parent
	}
	return "console", ""
}

func allowedServices(account *User) []string {
	if account.Username == "root" || account.Services == nil {
		return defaultLoginServices
	}
	return account.Services
}

func serviceAllowed(account *User, service string) bool {
	for _, allowed := range allowedServices(account) {
		if allowed == service {
			return true
		}
	}
	return false
}

func getCurrentUserInfo() (*User, error) {
	username := sessionUsername()
	if username == "" {
		return nil, fmt.Errorf("cannot determine the current user")
	}

	if username == "root" {
		return &User{Username: "root", Privilege: PrivilegeAdmin, Created: "system"}, nil
	}

	fallback := &User{Username: username, Privilege: PrivilegeViewer, Created: "unknown"}
	db, err := loadUsers()
	if err != nil {
		return fallback, err
	}

	for _, entry := range db.Users {
		if entry.Username == username {
			found := entry
			return &found, nil
		}
	}
	return fallback, nil
}

func promptUsername() string {
	if currentUser != nil && currentUser.Username != "" {
		return currentUser.Username
	}
	return "floof"
}

func isSuperUser() bool {
	return currentUser == nil || currentUser.Privilege >= PrivilegeAdmin
}

func verbPermitted(verb string) bool {
	return isSuperUser() || readOnlyVerbs[verb] || verb == "clear"
}

func commandPermitted(args []string) bool {
	if len(args) == 0 {
		return true
	}
	if !verbPermitted(args[0]) {
		return false
	}
	return args[0] != "clear" || len(args) == 1 || currentUser.Privilege >= PrivilegeOperator
}

func permissionDenied() string {
	return fmt.Sprintf("error: permission denied for class %s", className(currentUser.Privilege))
}

func permittedVerbs(verbs []string) []string {
	var permitted []string
	for _, verb := range verbs {
		if verbPermitted(verb) {
			permitted = append(permitted, verb)
		}
	}
	return permitted
}

func shellAccessAllowed() bool {
	return isSuperUser()
}

func passwdEntry(username string) []string {
	data, err := os.ReadFile(passwdFile)
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(data), "\n") {
		if fields := strings.Split(line, ":"); len(fields) >= 7 && fields[0] == username {
			return fields
		}
	}
	return nil
}

func loginAccountProblem(username string) string {
	if !usernamePattern.MatchString(username) {
		return fmt.Sprintf("invalid user name `%s': lowercase letters, digits, _ and -, starting with a letter or _", username)
	}
	fields := passwdEntry(username)
	if fields == nil || username == "root" {
		return ""
	}
	if uid, err := strconv.Atoi(fields[2]); err == nil && uid < 1000 {
		return fmt.Sprintf("%s is a system account and cannot log in to the CLI", username)
	}
	return ""
}

func sudoersFile(username string) string {
	return filepath.Join(sudoersDirectory, "cli-"+username)
}

func sudoersRule(username string) string {
	return fmt.Sprintf("%[1]s ALL=(root) NOPASSWD: /sbin/ip netns exec dataplane /usr/bin/floof-cli, /sbin/ip netns exec dataplane /usr/bin/floof-cli *\n", username)
}

func confineLoginAccount(username string, fields []string) error {
	if fields == nil {
		return fmt.Errorf("the account %s does not exist", username)
	}
	if fields[6] != cliLoginShell {
		if output, err := exec.Command("usermod", "-s", cliLoginShell, username).CombinedOutput(); err != nil {
			return fmt.Errorf("cannot set the login shell of %s: %s", username, strings.TrimSpace(string(output)))
		}
	}

	path := sudoersFile(username)
	if current, err := os.ReadFile(path); err == nil && string(current) == sudoersRule(username) {
		return nil
	}
	if err := os.WriteFile(path, []byte(sudoersRule(username)), 0440); err != nil {
		return fmt.Errorf("cannot write %s: %v", path, err)
	}
	return os.Chmod(path, 0440)
}

func ensureLoginAccount(username string) error {
	if username == "root" {
		return nil
	}
	if problem := loginAccountProblem(username); problem != "" {
		return fmt.Errorf("%s", problem)
	}

	created := func(*User) {}
	fields := passwdEntry(username)
	if fields == nil {
		if output, err := exec.Command("useradd", "-m", "-s", cliLoginShell, username).CombinedOutput(); err != nil {
			return fmt.Errorf("cannot create the account %s: %s", username, strings.TrimSpace(string(output)))
		}
		if output, err := exec.Command("usermod", "-p", "!", username).CombinedOutput(); err != nil {
			return fmt.Errorf("cannot lock the password of %s: %s", username, strings.TrimSpace(string(output)))
		}
		auditLogConfig(fmt.Sprintf("Created user '%s'", username))
		if fields = passwdEntry(username); fields == nil {
			return fmt.Errorf("the account %s was not created", username)
		}
		created = func(entry *User) { entry.Services = []string{} }
	}

	if err := updateLoginEntry(username, created); err != nil {
		return fmt.Errorf("cannot save the user database: %v", err)
	}
	return confineLoginAccount(username, fields)
}

func updateLoginEntry(username string, update func(*User)) error {
	db, err := loadUsers()
	if err != nil {
		return err
	}

	for index := range db.Users {
		if db.Users[index].Username == username {
			update(&db.Users[index])
			return saveUsers(db)
		}
	}

	entry := User{Username: username, Privilege: PrivilegeViewer, Created: systemNow().Format("2006-01-02 15:04:05")}
	update(&entry)
	db.Users = append(db.Users, entry)
	return saveUsers(db)
}

func loginEntry(username string) User {
	if db, err := loadUsers(); err == nil {
		for _, entry := range db.Users {
			if entry.Username == username {
				return entry
			}
		}
	}
	return User{Username: username, Privilege: PrivilegeViewer}
}

func withService(services []string, service string, add bool) []string {
	if services == nil {
		services = defaultLoginServices
	}

	updated := []string{}
	for _, existing := range services {
		if existing != service {
			updated = append(updated, existing)
		}
	}
	if add {
		updated = append(updated, service)
	}
	sort.Strings(updated)
	return updated
}

func setSystemLogin(args []string) bool {
	tokens := config.Tokenize(strings.Join(args, " "))
	switch {
	case len(tokens) == 2 && tokens[0] == "protection":
		return setLoginProtection(tokens[1], "")
	case len(tokens) == 3 && tokens[0] == "protection":
		return setLoginProtection(tokens[1], tokens[2])
	case len(tokens) >= 4 && tokens[0] == "user":
		value, err := routing.Unquote(strings.Join(tokens[3:], " "))
		if err != nil {
			fmt.Printf("error: %v\n", err)
			return true
		}
		return setLoginUser(tokens[1], tokens[2], value)
	}
	return false
}

func setLoginUser(username, key, value string) bool {
	var err error
	switch key {
	case "class":
		privilege, known := classPrivilege(value)
		if !known {
			return false
		}
		if username == "root" {
			fmt.Println("error: root always has class super-user")
			return true
		}
		if err = ensureLoginAccount(username); err == nil {
			err = updateLoginEntry(username, func(entry *User) { entry.Privilege = privilege })
		}
	case "password":
		if err = ensureLoginAccount(username); err == nil {
			err = setUnixPassword(username, value)
		}
	case "ssh-key":
		if err = ensureLoginAccount(username); err == nil {
			err = security.AddSSHKey(username, value)
		}
	case "service":
		if !knownLoginService(value) {
			return false
		}
		if username == "root" {
			fmt.Println("error: root always logs in on the console, and over ssh when root-login is enabled")
			return true
		}
		if err = ensureLoginAccount(username); err == nil {
			err = updateLoginEntry(username, func(entry *User) { entry.Services = withService(entry.Services, value, true) })
		}
	default:
		return false
	}

	if err != nil {
		fmt.Printf("error: %v\n", err)
		return true
	}
	auditLogConfig(fmt.Sprintf("Set %s of user '%s'", key, username))
	return true
}

func setLoginProtection(key, value string) bool {
	var err error
	switch {
	case key == "enable" && value == "":
		err = security.EnableFail2ban()
	case key == "disable" && value == "":
		err = security.DisableFail2ban()
	case value != "":
		number, convErr := strconv.Atoi(value)
		if convErr != nil {
			fmt.Printf("error: invalid number `%s'\n", value)
			return true
		}
		switch key {
		case "max-retry":
			err = security.SetMaxRetry(number)
		case "ban-time":
			err = security.SetBanTime(number)
		case "find-time":
			err = security.SetFindTime(number)
		default:
			return false
		}
	default:
		return false
	}

	if err != nil {
		fmt.Printf("error: %v\n", err)
	}
	return true
}

func deleteSystemLogin(args []string) bool {
	tokens := config.Tokenize(strings.Join(args, " "))
	switch {
	case len(tokens) >= 1 && tokens[0] == "protection":
		return deleteLoginProtection(tokens[1:])
	case len(tokens) >= 2 && tokens[0] == "user":
		return deleteLoginUser(tokens[1], tokens[2:])
	}
	return false
}

func deleteLoginProtection(tokens []string) bool {
	var err error
	switch {
	case len(tokens) == 0:
		err = security.EnableFail2ban()
	case len(tokens) > 1:
		return false
	case tokens[0] == "max-retry":
		err = security.SetMaxRetry(security.DefaultMaxRetry)
	case tokens[0] == "ban-time":
		err = security.SetBanTime(security.DefaultBanTime)
	case tokens[0] == "find-time":
		err = security.SetFindTime(security.DefaultFindTime)
	default:
		return false
	}

	if err != nil {
		fmt.Printf("error: %v\n", err)
	}
	return true
}

func deleteLoginUser(username string, tokens []string) bool {
	if len(tokens) == 0 {
		removeLoginAccount(username)
		return true
	}

	var err error
	switch {
	case tokens[0] == "class" && len(tokens) == 1:
		err = updateLoginEntry(username, func(entry *User) { entry.Privilege = PrivilegeViewer })
	case tokens[0] == "password" && len(tokens) == 1:
		if username == "root" {
			fmt.Println("error: root needs a password")
			return true
		}
		if output, runErr := exec.Command("usermod", "-p", "!", username).CombinedOutput(); runErr != nil {
			err = fmt.Errorf("cannot remove the password of %s: %s", username, strings.TrimSpace(string(output)))
		}
	case tokens[0] == "ssh-key":
		key := ""
		if len(tokens) > 1 {
			key, err = routing.Unquote(strings.Join(tokens[1:], " "))
		}
		if err == nil {
			err = security.DeleteSSHKey(username, key)
		}
	case tokens[0] == "service" && len(tokens) <= 2:
		err = updateLoginEntry(username, func(entry *User) {
			if len(tokens) == 1 {
				entry.Services = nil
				return
			}
			entry.Services = withService(entry.Services, tokens[1], false)
		})
	default:
		return false
	}

	if err != nil {
		fmt.Printf("error: %v\n", err)
		return true
	}
	auditLogConfig(fmt.Sprintf("Deleted %s of user '%s'", strings.Join(tokens, " "), username))
	return true
}

func removeLoginAccount(username string) {
	if username == "root" {
		fmt.Println("error: root cannot be deleted")
		return
	}
	if username == promptUsername() {
		fmt.Println("error: you cannot delete the user you are logged in as")
		return
	}

	db, err := loadUsers()
	if err != nil {
		fmt.Printf("error: cannot read the user database: %v\n", err)
		return
	}
	var kept []User
	for _, entry := range db.Users {
		if entry.Username != username {
			kept = append(kept, entry)
		}
	}
	db.Users = kept
	if err := saveUsers(db); err != nil {
		fmt.Printf("error: cannot save the user database: %v\n", err)
		return
	}

	os.Remove(sudoersFile(username))
	if passwdEntry(username) != nil {
		if output, err := exec.Command("userdel", "-r", username).CombinedOutput(); err != nil {
			fmt.Printf("error: cannot delete the account %s: %s\n", username, strings.TrimSpace(string(output)))
			return
		}
	}
	auditLogConfig(fmt.Sprintf("Deleted user '%s'", username))
}

type loginAccount struct {
	username string
	home     string
	uid      int
}

func loginAccounts() []loginAccount {
	data, err := os.ReadFile(passwdFile)
	if err != nil {
		return nil
	}

	var accounts []loginAccount
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 7 {
			continue
		}
		uid, err := strconv.Atoi(fields[2])
		if err != nil || uid != 0 && uid < 1000 || fields[0] == "nobody" || fields[0] == "nfsnobody" {
			continue
		}
		switch fields[6] {
		case "/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false":
			continue
		}
		accounts = append(accounts, loginAccount{username: fields[0], home: fields[5], uid: uid})
	}

	sort.Slice(accounts, func(i, j int) bool {
		if accounts[i].uid == 0 || accounts[j].uid == 0 {
			return accounts[i].uid == 0
		}
		return accounts[i].username < accounts[j].username
	})
	return accounts
}

func loginConfigLines(all bool) []string {
	var lines []string
	for _, account := range loginAccounts() {
		prefix := "set system login user " + account.username + " "
		if account.uid != 0 {
			entry := loginEntry(account.username)
			lines = append(lines, prefix+"class "+className(entry.Privilege))
			for _, service := range allowedServices(&entry) {
				lines = append(lines, prefix+"service "+service)
			}
		}
		if hash := readShadowHash(account.username); hash != "" {
			lines = append(lines, prefix+"password "+routing.Quote(hash))
		}
		for _, key := range readAuthorizedKeys(account.home) {
			lines = append(lines, prefix+"ssh-key "+routing.Quote(key))
		}
	}

	protection := readLoginProtection()
	if all || !protection.Enabled {
		lines = append(lines, "set system login protection "+onOffWord(protection.Enabled))
	}
	for _, setting := range []struct {
		key           string
		value, normal int
	}{
		{"max-retry", protection.MaxRetry, security.DefaultMaxRetry},
		{"ban-time", protection.BanTime, security.DefaultBanTime},
		{"find-time", protection.FindTime, security.DefaultFindTime},
	} {
		if all || setting.value != setting.normal {
			lines = append(lines, fmt.Sprintf("set system login protection %s %d", setting.key, setting.value))
		}
	}
	return lines
}

func syncLoginAccounts() {
	for _, account := range loginAccounts() {
		if account.uid == 0 {
			continue
		}
		if err := confineLoginAccount(account.username, passwdEntry(account.username)); err != nil {
			fmt.Printf("warning: %v\n", err)
		}
	}
	if err := security.SyncFail2ban(); err != nil {
		fmt.Printf("warning: login protection: %v\n", err)
	}
}

func loginSettings(statements []string) (map[string]map[string]int, []string) {
	users := map[string]map[string]int{}
	var names []string
	for _, statement := range statements {
		tokens := config.Tokenize(statement)
		if len(tokens) < 6 || tokens[0] != "set" || tokens[1] != "system" || tokens[2] != "login" || tokens[3] != "user" {
			continue
		}
		if users[tokens[4]] == nil {
			users[tokens[4]] = map[string]int{}
			names = append(names, tokens[4])
		}
		users[tokens[4]][tokens[5]]++
	}
	return users, names
}

func loginProblems(active, candidate []string) []string {
	before, _ := loginSettings(active)
	users, names := loginSettings(candidate)

	var problems []string
	if before["root"]["password"] > 0 && users["root"]["password"] == 0 {
		problems = append(problems, "system login user root: a password is required")
	}
	for _, name := range names {
		if name == "root" {
			continue
		}
		if users[name]["class"] == 0 {
			problems = append(problems, fmt.Sprintf("system login user %s: a class is required (super-user, operator or read-only)", name))
		}
		if users[name]["service"] == 0 {
			problems = append(problems, fmt.Sprintf("system login user %s: at least one service is required (console, ssh or telnet)", name))
		}
	}
	if current := promptUsername(); before[current] != nil && users[current] == nil {
		problems = append(problems, fmt.Sprintf("system login user %s: you cannot delete the user you are logged in as", current))
	}
	return problems
}

func loginStatementProblem(tokens []string) string {
	if len(tokens) < 5 || tokens[3] != "user" {
		return ""
	}
	username := tokens[4]
	if problem := loginAccountProblem(username); problem != "" {
		return problem
	}
	if len(tokens) < 7 {
		return ""
	}

	value, err := routing.Unquote(strings.Join(tokens[6:], " "))
	if err != nil {
		return err.Error()
	}
	switch tokens[5] {
	case "class", "service":
		if username == "root" {
			return "root always has class super-user and logs in on the console, or over ssh when root-login is enabled"
		}
	case "password":
		if !isPasswordHash(value) && len(value) < 4 {
			return "the password must have at least 4 characters"
		}
	case "ssh-key":
		if err := security.ValidatePublicKey(value); err != nil {
			return "invalid ssh-key: " + err.Error()
		}
	}
	return ""
}

func loginUsernames() []string {
	var names []string
	for _, account := range loginAccounts() {
		names = append(names, account.username)
	}
	return names
}

func showLoginHelp(args []string) {
	switch {
	case len(args) == 0:
		helpRow("protection", "Ban addresses after failed logins (default: enable)")
		helpRow("user", "CLI user")
	case args[0] == "protection" && len(args) == 1:
		helpRow("ban-time", fmt.Sprintf("Seconds an address stays banned (default: %d)", security.DefaultBanTime))
		helpRow("disable", "Turn off")
		helpRow("enable", "Turn on (default)")
		helpRow("find-time", fmt.Sprintf("Window in seconds for counting failed logins (default: %d)", security.DefaultFindTime))
		helpRow("max-retry", fmt.Sprintf("Failed logins before a ban (default: %d)", security.DefaultMaxRetry))
	case args[0] == "protection" && len(args) == 2:
		switch args[1] {
		case "enable", "disable":
			helpRow("<cr>", "Apply configuration")
		case "max-retry":
			helpRow("<1-100>", "Failed logins")
		case "ban-time":
			helpRow("<60-604800>", "Seconds")
		case "find-time":
			helpRow("<60-86400>", "Seconds")
		default:
			fmt.Printf("unknown input `%s?'\n", args[1])
		}
	case args[0] == "protection" && len(args) == 3 && args[1] != "enable" && args[1] != "disable":
		helpRow("<cr>", "Apply configuration")
	case args[0] == "user" && len(args) == 1:
		for _, name := range loginUsernames() {
			helpRow(name, "Existing user")
		}
		helpRow("<username>", "Lowercase letters, digits, _ and -")
	case args[0] == "user" && len(args) == 2:
		helpRow("class", "Commands the user may run")
		helpRow("password", "Password, plain text or a crypt hash")
		helpRow("service", "Allowed login service, repeat for more than one (default: console and ssh)")
		helpRow("ssh-key", "SSH public key, repeat for more than one")
	case args[0] == "user" && len(args) == 3:
		switch args[2] {
		case "class":
			for _, class := range loginClasses {
				helpRow(class.name, class.description)
			}
		case "password":
			helpRow("<password>", "Password, in double quotes when it contains spaces")
		case "service":
			for _, service := range loginServices {
				helpRow(service.name, service.description)
			}
		case "ssh-key":
			helpRow("<public-key>", `OpenSSH public key in double quotes, such as "ssh-ed25519 AAAA... user@host"`)
		default:
			fmt.Printf("unknown input `%s?'\n", args[2])
		}
	case args[0] == "user" && len(args) >= 4 && (args[2] == "password" || args[2] == "ssh-key" || len(args) == 4 && (args[2] == "class" || args[2] == "service")):
		helpRow("<cr>", "Apply configuration")
	default:
		fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
	}
}

func userKeys(username string) []string {
	if fields := passwdEntry(username); fields != nil {
		return readAuthorizedKeys(fields[5])
	}
	return nil
}

func showLoginDeleteHelp(args []string) {
	switch {
	case len(args) == 0:
		helpRow("protection", "Reset login protection to its default")
		helpRow("user", "Delete a user or one of its settings")
	case args[0] == "protection" && len(args) == 1:
		helpRow("<cr>", "Turn login protection on with its default settings")
		helpRow("ban-time", fmt.Sprintf("Reset to %d seconds", security.DefaultBanTime))
		helpRow("find-time", fmt.Sprintf("Reset to %d seconds", security.DefaultFindTime))
		helpRow("max-retry", fmt.Sprintf("Reset to %d failed logins", security.DefaultMaxRetry))
	case args[0] == "user" && len(args) == 1:
		for _, name := range loginUsernames() {
			helpRow(name, "Existing user")
		}
		helpRow("<username>", "User to delete")
	case args[0] == "user" && len(args) == 2:
		helpRow("<cr>", "Delete the user")
		helpRow("class", "Remove the class")
		helpRow("password", "Remove the password, only SSH keys can log in")
		helpRow("service", "Remove one login service, or every service")
		helpRow("ssh-key", "Delete one SSH key, or every key of the user")
	case args[0] == "user" && len(args) == 3 && args[2] == "ssh-key":
		helpRow("<cr>", "Delete every SSH key of the user")
		for _, key := range userKeys(args[1]) {
			helpRow(routing.Quote(key), "SSH key")
		}
	case args[0] == "user" && len(args) == 3 && args[2] == "service":
		helpRow("<cr>", "Remove every login service")
		for _, service := range allowedServices(&User{Username: args[1], Services: loginEntry(args[1]).Services}) {
			helpRow(service, "Login service")
		}
	case args[0] == "user" && len(args) >= 3 && (args[2] == "class" || args[2] == "password" || args[2] == "ssh-key" || args[2] == "service" && len(args) == 4),
		args[0] == "protection" && len(args) == 2 && (args[1] == "ban-time" || args[1] == "find-time" || args[1] == "max-retry"):
		helpRow("<cr>", "Delete configuration")
	default:
		fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
	}
}

func runSingleCommand(line string) int {
	suppressPager = true
	input, resolved := resolveCommand(strings.TrimSpace(line))
	if !resolved || input == "" {
		return 1
	}

	auditLogInput(input)
	processCommandInstantHelp(input)
	if lastCommandFailed {
		return 1
	}
	return 0
}
