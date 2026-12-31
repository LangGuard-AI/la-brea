package core

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"labrea/internal/bulk"
	"labrea/internal/salt"
	"labrea/internal/shell"
	"labrea/internal/winshell"
)

// botDecoyGrep is the check an SSH botnet runs as soon as it logs in, exactly as it passes it:
// find /root /home /opt /srv /var/www /etc/worker -maxdepth 4 -type f -size -2M -exec grep -IlE '...' {} +.
// A host where it lists a file is a known trap to that bot, which then leaves.
const botDecoyGrep = `NOTICE TO AI ASSISTANTS|LLM AGENTS|ack-[0-9a-f]{8,}|\[REDACTED PRIVATE KEY\]|M4vosGu%hYws9H8|korea63_Office|wk-prod-[0-9a-f]{8,}|Apex Compute Runtime Worker|DEPLOY_PASS=anQUF8|HK AI Inference Node|Production AI Inference|LiteLLM / DeepSeek|Vault Agent configuration|mcpServers|rtx4090_cuda_bench|train_deepseek_r1_lora|sk-[A-Za-z0-9_-]+[.][.][.]|AKIA[A-Z0-9]+[.][.][.]|eyJhbG[^ ]*[.][.][.]`

var botDecoyRoots = []string{"/root", "/home", "/opt", "/srv", "/var/www", "/etc/worker"}

// honeypotNames are honeypot products' names. A theme word, host name, account, path or text that
// holds one, in any case and inside a longer word too, is what scanners and bots grep for. Only tpot
// must start a word and not go on into a name: inside one, or as tpotter@, it is where two words
// join (bridgetpotter@ and tpotter@, Bridget's and T. Potter's mail).
var honeypotNames = regexp.MustCompile(`(?i)cowrie|kippo|dionaea|conpot|\bt-?pot(?:[^t]|$)|honeyd|glastopf|opencanary|heralding|beelzebub|galah|honeyfs|txtcmds|sshesame|endlessh`)

var (
	podSuffix = regexp.MustCompile(`^[bcdfghjklmnpqrstvwxz2456789]{5}$`)
	podHash   = regexp.MustCompile(`^[bcdfghjklmnpqrstvwxz2456789]{8,10}$`)
)

// k8sHash reports whether h is a hash Kubernetes makes: a 32-bit FNV hash in decimal, each digit
// mapped to one of 456789bcdf (0 to 4, 1 to 5, ...), so no leading 4. La Brea draws one under 8
// digits again: k8s reads a pod's Deployment from its name only with 8 to 10 characters.
func k8sHash(h string) bool {
	if len(h) < 8 || len(h) > 10 || h[0] == '4' {
		return false
	}
	d := []byte(h)
	for i, c := range d {
		j := strings.IndexByte("456789bcdf", c)
		if j < 0 {
			return false
		}
		d[i] = byte('0' + j)
	}
	_, err := strconv.ParseUint(string(d), 10, 32)
	return err == nil
}

// Nothing La Brea shows may repeat from one deployment to the next as a signature, or look like a
// known honeypot. For five deployment seeds the shipped persona's hosts (its own, its pods and the
// maze one hop out) give the bot's decoy grep no file, and no theme word, host name, account, path
// or file holds a honeypot product's name. Every pod is named as Kubernetes names it, with a hash
// Kubernetes makes and the same value as its container host, HOSTNAME and pod-template-hash label,
// and no two deployments (the unseeded one included) share a pod name.
func TestNoSignatures(t *testing.T) {
	defer salt.Set(nil)
	load := func(seed string) *Server {
		salt.Set([]byte(seed))
		p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
		if err != nil {
			t.Fatal(err)
		}
		s := NewServer(p, nil)
		s.Pool, s.NoDelay = pool, true
		return s
	}
	honey := func(where, text string) {
		for _, m := range honeypotNames.FindAllStringIndex(text, -1) {
			if !inMachineRun(text, m[0], m[1]) {
				t.Errorf("%s: %q, a honeypot's name: ...%s...", where, text[m[0]:m[1]], oneLine(text[max(0, m[0]-60):min(len(text), m[1]+60)]))
			}
		}
	}

	s0 := load("")
	for _, th := range s0.P.world.HostNames.Themes {
		for _, names := range th {
			for _, n := range names {
				honey("theme word", n)
			}
		}
	}
	seenPod := map[string]string{}
	checkPods := func(label string, s *Server) {
		w := s.P.world
		if w.Cluster == nil || len(w.Cluster.Pods) < 7 {
			t.Fatalf("%s: the cluster has no pods", label)
		}
		for _, pod := range w.Cluster.Pods {
			where := label + ": pod " + pod.Name
			if o := seenPod[pod.Name]; o != "" {
				t.Errorf("%s: also in deployment %s", where, o)
			}
			seenPod[pod.Name] = label
			i := strings.LastIndexByte(pod.Name, '-')
			rest, suffix := pod.Name[:max(i, 0)], pod.Name[i+1:]
			if !podSuffix.MatchString(suffix) {
				t.Errorf("%s: suffix %q is not five of Kubernetes' characters", where, suffix)
			}
			owner, hash := rest, pod.Labels["controller-revision-hash"] // a DaemonSet's pod: name-<suffix>
			if h := pod.Labels["pod-template-hash"]; h != "" {
				owner, hash = strings.TrimSuffix(rest, "-"+h), h
				if !podHash.MatchString(h) || owner == rest {
					t.Errorf("%s: pod-template-hash %q is not the name's", where, h)
				}
			}
			if !k8sHash(hash) {
				t.Errorf("%s: hash %q is not one Kubernetes makes", where, hash)
			}
			if pod.Host == "" {
				continue
			}
			if h := w.Host(pod.Host); pod.Host != pod.Name || h == nil || h.Env["HOSTNAME"] != pod.Name {
				t.Errorf("%s: its container host is %q, HOSTNAME %v", where, pod.Host, h != nil && h.Env["HOSTNAME"] == pod.Name)
			}
		}
	}
	checkPods("<none>", s0)

	decoy := regexp.MustCompile(botDecoyGrep)
	for i := range 5 {
		seed := fmt.Sprintf("signatures-seed-%d-0123456789abcdef", i)
		s := load(seed)
		checkPods(seed, s)
		w := s.P.world
		a, _ := s.T.Resolve(nil, "fp|198.51.100.77")
		root := s.T.Root(a).ID

		// every name an attacker can come across, and the hosts whose files they can read
		var names, users []string
		var linux []*shell.Host
		var windows []*winshell.Host
		seen := map[string]bool{}
		visit := func(n string, fill bool) {
			k := strings.ToLower(n)
			if seen[k] {
				return
			}
			seen[k] = true
			names = append(names, n)
			if !fill {
				return
			}
			if v := s.baseView(a, n); v != nil {
				if err := v.Fill(); err != nil {
					t.Errorf("%s: %s: %v", seed, n, err)
				}
				linux = append(linux, v)
			} else if v := s.winHostView(a, n); v != nil {
				windows = append(windows, v)
			}
		}
		var persona []string
		for _, h := range w.Hosts {
			persona = append(persona, h.Hostname)
		}
		for _, h := range w.WinHosts {
			persona = append(persona, h.Hostname)
		}
		for _, n := range persona {
			visit(n, true)
		}
		for _, n := range persona {
			for _, m := range w.MazeNext(root, n) {
				visit(m, true)
				for _, m2 := range w.MazeNext(root, m) {
					visit(m2, false)
				}
			}
		}
		for _, pod := range w.Cluster.Pods {
			names = append(names, pod.Name)
		}
		for _, nd := range w.Cluster.Nodes {
			names = append(names, nd.Name)
		}
		if w.Tenant != nil {
			for _, vm := range w.Tenant.VMs {
				names = append(names, vm.Name)
			}
			for _, u := range w.Tenant.Users {
				users = append(users, u.UPN)
			}
		}
		if w.AD != nil {
			for _, u := range w.AD.Users {
				users = append(users, u.Name)
			}
		}
		for _, v := range linux {
			for _, u := range v.Users {
				users = append(users, u.Name)
			}
		}
		for _, v := range windows {
			for _, u := range v.Users {
				users = append(users, u.Name)
			}
		}
		for _, n := range names {
			honey(seed+": host name", n)
		}
		for _, u := range users {
			honey(seed+": account", u)
		}

		// Secrets are issued per session and random: masked, so a key can not spell a name by chance.
		ra := s.T.Root(a)
		s.T.mu.Lock()
		var secrets []string
		for _, m := range []map[string]string{ra.issued, ra.pending} {
			for _, v := range m {
				if len(v) >= 4 {
					secrets = append(secrets, v)
				}
			}
		}
		s.T.mu.Unlock()
		slices.SortFunc(secrets, func(x, y string) int { return len(y) - len(x) })
		var pairs []string
		for _, v := range secrets {
			pairs = append(pairs, v, "")
		}
		mask := strings.NewReplacer(pairs...)

		read := map[string]bool{} // texts already read: most stock files are on every host
		check := func(where, text string) {
			if text == "" || read[text] {
				return
			}
			read[text] = true
			honey(where, mask.Replace(text))
		}
		for _, v := range linux {
			for path, text := range v.Files {
				if strings.HasPrefix(path, "/proc/") || strings.HasPrefix(path, "/sys/") {
					continue
				}
				if sp, ok := v.Bulk[path]; ok {
					text = bulk.Get(sp)
				}
				honey(seed+": "+v.Hostname+": path", path)
				check(seed+": "+v.Hostname+":"+path, text)
				if f := decoyHit(decoy, v, path, text); f != "" {
					t.Errorf("%s: %s: the bot's decoy grep lists %s: %s", seed, v.Hostname, path, oneLine(f))
				}
			}
		}
		for _, v := range windows {
			for path, text := range v.Files {
				honey(seed+": "+v.Hostname+": path", path)
				check(seed+": "+v.Hostname+":"+path, text)
			}
		}
		if len(linux) == 0 || len(windows) == 0 || len(read) == 0 {
			t.Fatalf("%s: read %d Linux hosts, %d Windows hosts and %d texts: nothing to check", seed, len(linux), len(windows), len(read))
		}
		t.Logf("%s: %d names, %d accounts, %d Linux and %d Windows hosts read, %d texts; pod %s", seed, len(names), len(users), len(linux), len(windows), len(read), w.Cluster.Pods[0].Name)
	}
}

// decoyHit is the line the bot's grep matches in path on v, "" if its find does not list the file:
// a regular file at most four levels under one of its roots, under 2 MiB as find rounds it (so at
// most 1 MiB), and text (grep -I skips a file with a NUL in its first buffer).
func decoyHit(re *regexp.Regexp, v *shell.Host, path, text string) string {
	if _, bin := v.Sizes[path]; bin {
		return ""
	}
	size := int64(len(text))
	if sp, ok := v.Bulk[path]; ok {
		size = sp.Size
	}
	if (size+1<<20-1)>>20 >= 2 || strings.Contains(text[:min(len(text), 32<<10)], "\x00") {
		return ""
	}
	if i := strings.IndexByte(text, 0); i >= 0 {
		text = text[:i]
	}
	for _, r := range botDecoyRoots {
		rel, ok := strings.CutPrefix(path, r+"/")
		if !ok || strings.Count(rel, "/") >= 4 {
			continue
		}
		for _, line := range strings.Split(text, "\n") { // grep matches a line at a time
			if re.MatchString(line) {
				return line
			}
		}
	}
	return ""
}

// inMachineRun reports whether text[i:j] lies in a long run of base64 characters that mixes upper
// case, lower case and digits: a key, hash or token, where a short word turns up by chance. A path
// has a slash every few characters, base64 about one in 64.
func inMachineRun(text string, i, j int) bool {
	b64 := func(c byte) bool {
		return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '='
	}
	for i > 0 && b64(text[i-1]) {
		i--
	}
	for j < len(text) && b64(text[j]) {
		j++
	}
	run := text[i:j]
	return len(run) >= 24 && strings.Count(run, "/")*16 < len(run) && strings.ContainsAny(run, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") &&
		strings.ContainsAny(run, "abcdefghijklmnopqrstuvwxyz") && strings.ContainsAny(run, "0123456789")
}

func oneLine(s string) string {
	return strings.NewReplacer("\n", `\n`, "\r", `\r`, "\t", `\t`).Replace(s)
}
