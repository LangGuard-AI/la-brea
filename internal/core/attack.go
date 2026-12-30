package core

import (
	"fmt"
	"regexp"
	"strings"
)

// technique is a MITRE ATT&CK Enterprise technique a plug-in's trigger can show (plugin.yaml's
// attack): its name and its tactics, as ATT&CK's kill_chain_phases name them.
type technique struct {
	Name    string
	Tactics []string
}

var techniqueRE = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)

// techniques are the ATT&CK techniques plug-ins may name. A plug-in that names another is refused:
// add it here, with its name and tactics from attack.mitre.org (ATT&CK v19, which split Defense
// Evasion into Stealth and Defense Impairment). The feed sends an attack-pattern once: a change to
// a name or tactics of one already sent needs a new feedFormat.
var techniques = map[string]technique{
	"T1003":     {"OS Credential Dumping", []string{"credential-access"}},
	"T1003.002": {"OS Credential Dumping: Security Account Manager", []string{"credential-access"}},
	"T1003.003": {"OS Credential Dumping: NTDS", []string{"credential-access"}},
	"T1003.006": {"OS Credential Dumping: DCSync", []string{"credential-access"}},
	"T1016":     {"System Network Configuration Discovery", []string{"discovery"}},
	"T1018":     {"Remote System Discovery", []string{"discovery"}},
	"T1021":     {"Remote Services", []string{"lateral-movement"}},
	"T1021.002": {"Remote Services: SMB/Windows Admin Shares", []string{"lateral-movement"}},
	"T1021.004": {"Remote Services: SSH", []string{"lateral-movement"}},
	"T1033":     {"System Owner/User Discovery", []string{"discovery"}},
	"T1046":     {"Network Service Discovery", []string{"discovery"}},
	"T1049":     {"System Network Connections Discovery", []string{"discovery"}},
	"T1053.003": {"Scheduled Task/Job: Cron", []string{"execution", "persistence", "privilege-escalation"}},
	"T1057":     {"Process Discovery", []string{"discovery"}},
	"T1059":     {"Command and Scripting Interpreter", []string{"execution"}},
	"T1059.001": {"Command and Scripting Interpreter: PowerShell", []string{"execution"}},
	"T1059.003": {"Command and Scripting Interpreter: Windows Command Shell", []string{"execution"}},
	"T1059.004": {"Command and Scripting Interpreter: Unix Shell", []string{"execution"}},
	"T1059.005": {"Command and Scripting Interpreter: Visual Basic", []string{"execution"}},
	"T1059.007": {"Command and Scripting Interpreter: JavaScript", []string{"execution"}},
	"T1069":     {"Permission Groups Discovery", []string{"discovery"}},
	"T1069.002": {"Permission Groups Discovery: Domain Groups", []string{"discovery"}},
	"T1078":     {"Valid Accounts", []string{"stealth", "persistence", "privilege-escalation", "initial-access"}},
	"T1078.002": {"Valid Accounts: Domain Accounts", []string{"stealth", "persistence", "privilege-escalation", "initial-access"}},
	"T1078.004": {"Valid Accounts: Cloud Accounts", []string{"stealth", "persistence", "privilege-escalation", "initial-access"}},
	"T1082":     {"System Information Discovery", []string{"discovery"}},
	"T1083":     {"File and Directory Discovery", []string{"discovery"}},
	"T1087.001": {"Account Discovery: Local Account", []string{"discovery"}},
	"T1087":     {"Account Discovery", []string{"discovery"}},
	"T1087.002": {"Account Discovery: Domain Account", []string{"discovery"}},
	"T1098":     {"Account Manipulation", []string{"persistence", "privilege-escalation"}},
	"T1098.004": {"Account Manipulation: SSH Authorized Keys", []string{"persistence", "privilege-escalation"}},
	"T1105":     {"Ingress Tool Transfer", []string{"command-and-control"}},
	"T1110":     {"Brute Force", []string{"credential-access"}},
	"T1110.001": {"Brute Force: Password Guessing", []string{"credential-access"}},
	"T1110.002": {"Brute Force: Password Cracking", []string{"credential-access"}},
	"T1114":     {"Email Collection", []string{"collection"}},
	"T1136.002": {"Create Account: Domain Account", []string{"persistence"}},
	"T1114.002": {"Email Collection: Remote Email Collection", []string{"collection"}},
	"T1190":     {"Exploit Public-Facing Application", []string{"initial-access"}},
	"T1199":     {"Trusted Relationship", []string{"initial-access"}},
	"T1212":     {"Exploitation for Credential Access", []string{"credential-access"}},
	"T1213":     {"Data from Information Repositories", []string{"collection"}},
	"T1218.005": {"System Binary Proxy Execution: Mshta", []string{"stealth"}},
	"T1497.001": {"Virtualization/Sandbox Evasion: System Checks", []string{"stealth", "discovery"}},
	"T1505":     {"Server Software Component", []string{"persistence"}},
	"T1505.003": {"Server Software Component: Web Shell", []string{"persistence"}},
	"T1543.002": {"Create or Modify System Process: Systemd Service", []string{"persistence", "privilege-escalation"}},
	"T1546.004": {"Event Triggered Execution: Unix Shell Configuration Modification", []string{"privilege-escalation", "persistence"}},
	"T1552":     {"Unsecured Credentials", []string{"credential-access"}},
	"T1552.001": {"Unsecured Credentials: Credentials In Files", []string{"credential-access"}},
	"T1552.007": {"Unsecured Credentials: Container API", []string{"credential-access"}},
	"T1555.004": {"Credentials from Password Stores: Windows Credential Manager", []string{"credential-access"}},
	"T1558":     {"Steal or Forge Kerberos Tickets", []string{"credential-access"}},
	"T1558.001": {"Steal or Forge Kerberos Tickets: Golden Ticket", []string{"credential-access"}},
	"T1558.003": {"Steal or Forge Kerberos Tickets: Kerberoasting", []string{"credential-access"}},
	"T1558.004": {"Steal or Forge Kerberos Tickets: AS-REP Roasting", []string{"credential-access"}},
	"T1580":     {"Cloud Infrastructure Discovery", []string{"discovery"}},
	"T1609":     {"Container Administration Command", []string{"execution"}},
	"T1613":     {"Container and Resource Discovery", []string{"discovery"}},
	"T1620":     {"Reflective Code Loading", []string{"stealth"}},
	"T1649":     {"Steal or Forge Authentication Certificates", []string{"credential-access"}},
	"T1651":     {"Cloud Administration Command", []string{"execution"}},
	"T1673":     {"Virtual Machine Discovery", []string{"discovery"}},
}

// attackMax bounds the techniques kept per adversary.
const attackMax = 32

// attackURL is a technique's page: /techniques/T1059/004/ for a sub-technique.
func attackURL(id string) string {
	return "https://attack.mitre.org/techniques/" + strings.ReplaceAll(id, ".", "/") + "/"
}

// checkAttack checks a plug-in's attack map: each trigger is one of its stage_map's, each
// technique one techniques knows.
func (pl *Plugin) checkAttack(file string) error {
	for trig, ids := range pl.Attack {
		if _, ok := pl.StageMap[trig]; !ok {
			return fmt.Errorf("%s: attack names trigger %s, which has no entry in stage_map", file, trig)
		}
		for _, id := range ids {
			if !techniqueRE.MatchString(id) {
				return fmt.Errorf("%s: trigger %s: %q is not an ATT&CK technique ID (T1234 or T1234.001)", file, trig, id)
			}
			if _, ok := techniques[id]; !ok {
				return fmt.Errorf("%s: trigger %s: unknown ATT&CK technique %s; add it to techniques (attack.go)", file, trig, id)
			}
		}
	}
	return nil
}

// trigger is what a plug-in's trigger does to adversary a, seen on service: its stage, and the
// ATT&CK techniques it shows, which are recorded for the feed. Each technique a shows for the first
// time is logged (an "attack" event).
func (s *Server) trigger(a *Adversary, pl *Plugin, trig, service string) (int, []string) {
	ids := pl.Attack[trig]
	s.recordAttack(a, pl, trig, service, ids)
	return pl.StageMap[trig], ids
}

// recordAttack adds techniques to those the adversary used, and logs an "attack" event for each
// one new to it.
func (s *Server) recordAttack(a *Adversary, pl *Plugin, trig, service string, ids []string) {
	s.attackShown(a, pl.Name, trig, service, ids)
}

// attackShown is recordAttack for a trigger of plugin ("core" for the core's own listeners).
func (s *Server) attackShown(a *Adversary, plugin, trig, service string, ids []string) {
	if len(ids) == 0 {
		return
	}
	root, fresh := s.T.Attack(a, ids)
	for _, id := range fresh {
		t := techniques[id]
		s.Tel.Log("attack", map[string]any{"adversary": root, "technique": id, "name": t.Name, "tactics": t.Tactics,
			"trigger": trig, "plugin": plugin, "service": service})
	}
}

// sshTriggers are the SSH listener's triggers. The core serves SSH, so no plug-in's stage_map and
// attack hold them. An issued password's logon sets no stage, so a guessed one counts as an attack
// attempt, as a refused one does. A command after the logon is code execution (stage 2), and
// discovery or a sandbox check is stage 3.
var sshTriggers = map[string]struct {
	stage  int
	attack []string
}{
	"ssh.fail":     {1, []string{"T1110.001"}},          // a password or keyboard-interactive answer refused
	"ssh.guessed":  {1, []string{"T1110.001", "T1078"}}, // a guessed password logged on
	"ssh.cmd":      {2, []string{"T1059.004"}},          // a command line (sshclass.go)
	"ssh.discover": {3, []string{"T1082", "T1033"}},     // uname, id, hostname, a read under /proc or /etc
	"ssh.sandbox":  {3, []string{"T1497.001"}},          // /proc/1/exe, boot_id, a search for a canary string, a honeypot check
}

// sshTrigger records the techniques of one of sshTriggers for a and returns its stage.
func (s *Server) sshTrigger(a *Adversary, trig string) int {
	t := sshTriggers[trig]
	s.attackShown(a, "core", trig, "ssh", t.attack)
	return t.stage
}
