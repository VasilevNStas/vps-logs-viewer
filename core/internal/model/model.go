package model

import "time"

const SchemaVersion = "0.1"

type Snapshot struct {
	SchemaVersion  string     `json:"schema_version"`
	ID             string     `json:"id"`
	Server         string     `json:"server"`
	CollectedAt    time.Time  `json:"collected_at"`
	DurationMS     int64      `json:"duration_ms"`
	Partial        bool       `json:"partial"`
	PartialReasons []string   `json:"partial_reasons,omitempty"`
	System         SystemInfo `json:"system"`
	Facts          Facts      `json:"facts"`
	Events         []Event    `json:"events"`
	Findings       []Finding  `json:"findings"`
	Summary        Summary    `json:"summary"`
}

type SystemInfo struct {
	OS        string `json:"os,omitempty"`
	OSID      string `json:"os_id,omitempty"`
	OSVersion string `json:"os_version,omitempty"`
	Kernel    string `json:"kernel,omitempty"`
	Uptime    string `json:"uptime,omitempty"`
}

type Facts struct {
	SSH       SSHConfigFacts `json:"ssh"`
	Users     UsersFacts     `json:"users"`
	OpenPorts []Port         `json:"open_ports"`
	Firewall  FirewallFacts  `json:"firewall"`
	SSHKeys   []SSHKeyFile   `json:"ssh_keys"`
	SSHDirs   []SSHDir       `json:"ssh_dirs"`
	Cron      CronFacts      `json:"cron"`
	Packages  PackagesFacts  `json:"packages"`
	Docker    DockerFacts    `json:"docker"`
	Resources ResourcesFacts `json:"resources"`
	AuthLog   AuthLogFacts   `json:"auth_log"`
	Services  ServicesFacts  `json:"services"`
}

type SSHConfigFacts struct {
	PermitRootLogin        string   `json:"permit_root_login,omitempty"`
	PasswordAuthentication string   `json:"password_authentication,omitempty"`
	PubkeyAuthentication   string   `json:"pubkey_authentication,omitempty"`
	PermitEmptyPasswords   string   `json:"permit_empty_passwords,omitempty"`
	X11Forwarding          string   `json:"x11_forwarding,omitempty"`
	Ports                  []string `json:"ports,omitempty"`
	Sources                []string `json:"sources,omitempty"`
}

type ShellUser struct {
	Name  string `json:"name"`
	UID   int    `json:"uid"`
	Home  string `json:"home,omitempty"`
	Shell string `json:"shell,omitempty"`
}

type UsersFacts struct {
	UIDZero    []string    `json:"uid_zero"`
	ShellUsers []ShellUser `json:"shell_users"`
	SudoUsers  []string    `json:"sudo_users,omitempty"`
}

type Port struct {
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Public   bool   `json:"public"`
}

type FirewallFacts struct {
	Installed   []string `json:"installed,omitempty"`
	ActiveUnits []string `json:"active_units,omitempty"`
	Status      string   `json:"status,omitempty"`
	Detail      string   `json:"detail,omitempty"`
}

type SSHKeyFile struct {
	Path     string `json:"path"`
	Mode     string `json:"mode,omitempty"`
	Owner    string `json:"owner,omitempty"`
	Group    string `json:"group,omitempty"`
	Keys     int    `json:"keys"`
	Readable bool   `json:"readable"`
}

type SSHDir struct {
	Path  string `json:"path"`
	Mode  string `json:"mode,omitempty"`
	Owner string `json:"owner,omitempty"`
	Group string `json:"group,omitempty"`
}

type CronFacts struct {
	UserCrontabPresent bool     `json:"user_crontab_present"`
	UserCrontab        []string `json:"user_crontab,omitempty"`
	SystemCronFiles    []string `json:"system_cron_files,omitempty"`
}

type PackagesFacts struct {
	Manager            string `json:"manager,omitempty"`
	Upgradable         int    `json:"upgradable"`
	SecurityUpgradable int    `json:"security_upgradable"`
}

type DockerContainer struct {
	Name  string `json:"name"`
	Image string `json:"image,omitempty"`
	Ports string `json:"ports,omitempty"`
}

type DockerFacts struct {
	Available  bool              `json:"available"`
	Containers []DockerContainer `json:"containers,omitempty"`
	Error      string            `json:"error,omitempty"`
}

type ResourcesFacts struct {
	Uptime   string `json:"uptime,omitempty"`
	DiskRoot string `json:"disk_root,omitempty"`
}

type AuthLogFacts struct {
	Source           string `json:"source,omitempty"`
	Readable         bool   `json:"readable"`
	LinesParsed      int    `json:"lines_parsed"`
	FailedLogins     int    `json:"failed_logins"`
	InvalidUsers     int    `json:"invalid_users"`
	SuccessfulLogins int    `json:"successful_logins"`
	SudoCommands     int    `json:"sudo_commands"`
	Hint             string `json:"hint,omitempty"`
}

type ServicesFacts struct {
	Fail2BanInstalled bool   `json:"fail2ban_installed"`
	Fail2BanState     string `json:"fail2ban_state,omitempty"`
}

type Event struct {
	Time     *time.Time `json:"time,omitempty"`
	Kind     string     `json:"kind"`
	Source   string     `json:"source,omitempty"`
	Actor    string     `json:"actor,omitempty"`
	SourceIP string     `json:"source_ip,omitempty"`
	Method   string     `json:"method,omitempty"`
	Message  string     `json:"message,omitempty"`
}

type Finding struct {
	RuleID         string   `json:"rule_id"`
	Severity       string   `json:"severity"`
	Category       string   `json:"category,omitempty"`
	Title          string   `json:"title"`
	Summary        string   `json:"summary"`
	Recommendation string   `json:"recommendation,omitempty"`
	Evidence       []string `json:"evidence,omitempty"`
}

type Summary struct {
	Status string         `json:"status"`
	Counts map[string]int `json:"counts"`
	Events int            `json:"events"`
}
