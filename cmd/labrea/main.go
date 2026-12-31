// Command labrea runs one persona of the La Brea tarpit.
package main

import (
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"labrea/internal/content"
	"labrea/internal/model"
	"labrea/internal/world"
	"log"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"labrea/internal/outbound"

	"labrea/internal/core"
	"labrea/internal/salt"
	"labrea/internal/sandbox"
)

func main() {
	persona := flag.String("persona", "personas/brindlewood/persona.yaml", "persona file")
	plugins := flag.String("plugins", "plugins", "plug-in folder")
	enable := flag.String("enable-plugins", "", "turn on these plug-ins beside the persona's own list: comma-separated names, or all (every plug-in in -plugins, the gated and the off ones too)")
	listen := flag.String("listen", ":8080", "listen address")
	cert := flag.String("tls-cert", "", "TLS certificate, PEM (enables HTTPS: on -tls-listen when that is set, else on -listen); read again within a minute of a change, so a renewal needs no restart")
	key := flag.String("tls-key", "", "TLS key, PEM, for -tls-cert")
	tlsListen := flag.String("tls-listen", "", "serve the site over HTTPS on this second address too, e.g. 10.0.1.10:443, with -tls-cert and -tls-key; -listen then stays plain HTTP (deploy/aws.md, HTTPS site on 443)")
	telPath := flag.String("telemetry", "-", "telemetry file, - for stdout")
	modelKeyHeader := flag.String("model-key-header", "", "header that carries $LABREA_MODEL_KEY as is, e.g. api-key for Azure OpenAI's /openai/v1 endpoint, or bearer for Authorization: Bearer (Bedrock API keys); empty sends it as Authorization: Bearer for -model-api chat and as x-api-key for messages. A value that is not a header name stops the start")
	modelURL := flag.String("model-url", "", "base URL of the model API for the shell's model fallback, e.g. https://api.openai.com/v1 or https://bedrock-mantle.us-east-1.api.aws/v1 (chat), or https://api.anthropic.com/v1 (messages, see -model-api); empty turns the fallback off. The key is read from $LABREA_MODEL_KEY. Model settings saved on the status page (model.json beside -seed-file) take the place of these flags")
	modelAPI := flag.String("model-api", "", "the API -model-url speaks: chat (OpenAI-compatible /chat/completions, the default; Amazon Bedrock serves it too) or messages (Anthropic's Messages API, /messages: Anthropic, or Claude on Amazon Bedrock's bedrock-mantle endpoint). Unset, $LABREA_MODEL_API")
	modelName := flag.String("model", "", "model name for -model-url")
	modelBody := flag.String("model-body", "", `request fields for -model-url to add or override, as a JSON object, e.g. {"reasoning_effort":"low"} or {"temperature":0}; null removes one: {"max_completion_tokens":null,"max_tokens":600} for a server that knows only max_tokens. A number for max_tokens or max_completion_tokens is the least a call sends, not a cap: a call that needs more (2000 for a Windows script, program or assembly call; 600 for a command) sends its own. Unset, $LABREA_MODEL_BODY`)
	exportURL := flag.String("export-url", "", "send every telemetry event to this collector as batched NDJSON; bearer token from $LABREA_EXPORT_TOKEN")
	hookURL := flag.String("webhook-url", "", "POST selected events to this URL, one JSON object each; bearer token from $LABREA_WEBHOOK_TOKEN, HMAC signature keyed by $LABREA_WEBHOOK_SECRET")
	hookFormat := flag.String("webhook-format", "json", "json (the raw event), text ({\"text\": ...} for Slack, Mattermost, Google Chat and Teams incoming webhooks), pagerduty (Events API v2; routing key from $LABREA_WEBHOOK_TOKEN) or teams (adaptive card for a Teams Workflows webhook)")
	hookEvents := flag.String("webhook-events", "adversary_detected", "comma-separated events for -webhook-url")
	k8sAPI := flag.String("k8s-api-listen", "", "serve the world cluster's Kubernetes API server on this address, e.g. :6443 (kubernetes plug-in)")
	smbL := flag.String("smb-listen", "", "serve SMB2 logons for the world's domain on this address, e.g. :445 (active-directory plug-in)")
	krbL := flag.String("kerberos-listen", "", "serve the domain's Kerberos KDC on this address, TCP and UDP, e.g. :88 (active-directory plug-in); a KDC on the web host's address is a tell, so use it only where the address poses as a DC")
	gcL := flag.String("gc-listen", "", "serve the global catalog on this address, e.g. :3268: the same directory as -ldap-listen (child domains' entries are not merged in)")
	ldapL := flag.String("ldap-listen", "", "serve the domain's LDAP on this address, e.g. :389 (active-directory plug-in); like the KDC, use it only where the address poses as a DC")
	dnsL := flag.String("dns-listen", "", "serve the domain's DNS on this address, TCP and UDP, e.g. :53: SRV records for the DC and A records for the persona's hosts (active-directory plug-in)")
	dnsAddr := flag.String("dns-dc-addr", "", "the address the DC's name resolves to: the public address the DNS listener is reached on (default: the address a query arrives on, when -dns-listen names one)")
	rdpL := flag.String("rdp-listen", "", "serve RDP network level authentication (login only) on this address, e.g. :3389 (active-directory plug-in)")
	winrmL := flag.String("winrm-listen", "", "serve WinRM (WS-Management over HTTP) on this address, e.g. :5985 (active-directory plug-in)")
	buildIn := flag.String("build-world", "", "offline: sanitize this captured world YAML into -world-out (secrets become ${issued:...} placeholders, names and addresses mapped by -world-map), print the report and exit")
	buildMap := flag.String("world-map", "", "renaming table for -build-world: names (real -> persona) and nets (IPv4 prefix -> prefix)")
	buildOut := flag.String("world-out", "world.yaml", "output of -build-world")
	replay := flag.String("replay", "", "run a recorded sequence (fixture YAML) against the persona in memory, print each step's status and stage, and exit; nonzero if an expectation fails")
	spool := flag.String("telemetry-spool", "", "keep export and webhook batches the receiver refused in this folder and resend them every 30 s (at-least-once delivery)")
	crashDir := flag.String("crash-dir", "", "save each input that crashed, timed out or panicked a parsing engine to this folder, for triage and fuzz seeds")
	sshL := flag.String("ssh-listen", "", "serve OpenSSH logins on this address, e.g. :22: a real SSH server whose shell is the emulated Linux host -ssh-host")
	phone := flag.String("phone", "", "the company's phone number as its site shows it: a number you own and answer; none by default (an invented one could be a real person's)")
	tld := flag.String("domain-tld", "", "end the generated company's domain in this TLD (e.g. co.uk), for a domain you have registered (-identity prints it); unset, each deployment takes one of the persona's TLDs, a name that may be someone else's")
	dnsZone := flag.String("dns-zone", "", "the AD (internal DNS) domain, a subdomain of the company's domain you delegate to -dns-listen, as labels under it: e.g. ad for ad.<domain> (default: the persona's, corp)")
	dnsRecords := flag.Bool("dns-records", false, "print the records to publish for the company's domain (public names, mail, and the delegation of -dns-zone with its glue) as a BIND zone file, and exit; needs -public-ip. Given the listener flags, it lists what they serve, and the delegation only with -dns-listen")
	publicIP := flag.String("public-ip", "", "the public address La Brea is reached on (on EC2 the Elastic IP; install.sh writes it): for -dns-records, and a value that holds it names the sensor, so the feed never reports it")
	sshKey := flag.String("ssh-key", "", "keep the seed every SSH host key is made from in this file (created if missing), so host keys survive restarts; empty makes new keys each start")
	sshHost := flag.String("ssh-host", "", "the world Linux host the SSH listener poses as (default: the database host)")
	adminL := flag.String("admin-listen", "", "serve the operator's status page on this address, e.g. 127.0.0.1:9090 or the management interface's IP (never one a tarpit listener uses); needs $LABREA_ADMIN_TOKEN")
	seedFile := flag.String("seed-file", "", "keep this deployment's seed in this file (created if missing): it makes the persona a different company, with its own names, addresses and IDs, from every other deployment. Empty makes a new one each start")
	showIdentity := flag.Bool("identity", false, "print what this deployment's seed makes of the persona and exit")
	showWorlds := flag.Int("worlds", 0, "with -identity: also list the companies inside the maze (the worlds plug-in's gateways lead to them) N levels deep")
	worldsMax := flag.Int("worlds-max", 16, "keep at most this many companies inside the maze loaded at once (about 4 MB each); 0 lets no one into any")
	lures := flag.String("lures", "", "accept the credentials of these lure kits (comma-separated names, see -lure); needs $LABREA_LURE_KEY")
	lure := flag.String("lure", "", "offline: write the lure kit NAME (a leaked .env for your own site that points scanners here, and snippets to serve it) to -lure-out and exit; needs $LABREA_LURE_KEY, -seed-file and -lure-host, and the -persona, -plugins, -ssh-listen, -ssh-host, -plugin-listen and -plugin-tls this deployment runs with (a node service in -plugin-listen, such as rules, gets a web client for your site too)")
	lureHost := flag.String("lure-host", "", "for -lure: the DNS name you point at this deployment's public address")
	lureOut := flag.String("lure-out", "", "for -lure: the kit's folder (default ./lure-NAME)")
	pluginL := flag.String("plugin-listen", "", "serve plug-ins' services on addresses of their own: NAME=ADDR[,NAME=ADDR], e.g. vite=:5173 (the vite-dev-server plug-in's dev server); each address poses as the service's host port forwarded (a NAT rule, or a tunnel left up)")
	pluginTLS := flag.String("plugin-tls", "", "serve these -plugin-listen services over TLS: NAME=CERT:KEY[,NAME=CERT:KEY] (PEM files); a service whose plug-in says it speaks TLS presents its host's own certificate without one")
	kubelet := flag.String("kubelet-listen", "", "serve the kubelet of the cluster's self node on this address, e.g. :10250 (kubernetes plug-in)")
	asnDB := flag.String("asn-db", "", "IP-to-ASN table for the threat intelligence feed's AS and hosting provider and the status page's Networks view: iptoasn.com's ip2asn-v4.tsv or ip2asn-combined.tsv, plain or .gz; read from disk, never looked up online")
	feedIgnore := flag.String("feed-ignore", "", "never report these in the threat intelligence feed: comma-separated addresses, CIDRs (your own scanners) and domain suffixes")
	operatorNets := flag.String("operator-nets", "own", "addresses whose traffic is the operator's: own (this host's interface addresses, loopback, the listen addresses, -public-ip and -dns-dc-addr), IP addresses and CIDRs, comma separated; none turns it off. Operator events are logged with operator:true and kept out of the feed, the counts and the webhook")
	feedTLP := flag.String("feed-tlp", "white", "the threat intelligence feed's TLP marking: white (or clear), green, amber, amber+strict or red")
	feedPush := flag.String("feed-push-url", "", "also push the threat intelligence feed to this TAXII 2.1 collection you can write to (https://host/<api-root>/collections/<id>/): new and changed objects every minute; credentials from $LABREA_FEED_PUSH_TOKEN (Bearer) or $LABREA_FEED_PUSH_USER and $LABREA_FEED_PUSH_PASSWORD (Basic)")
	otxURL := flag.String("otx-url", "https://otx.alienvault.com", "the 0-Day check: look up the first public address of each new adversary in AlienVault OTX at this URL. On only with an OTX API key, from $LABREA_OTX_KEY or the status page (Settings). An address OTX has in no pulse makes the adversary 0-Day: the status page shows it, and the feed says x_labrea_zero_day on its addresses")
	feedExport := flag.String("feed-export", "", "offline: write the threat intelligence feed (a STIX 2.1 bundle) from the store beside -seed-file to this file, and exit")
	publicPlan := flag.Bool("public-plan", false, "offline: print this deployment's public plan, the common services the tarpit address serves and their ports (the seed chooses them), as listener flags for install.sh, and exit; needs -seed-file (created if missing), -public-addr, and the -persona, -plugins and -enable-plugins the deployment runs with")
	publicAddr := flag.String("public-addr", "", "the tarpit address, for -public-plan and -public-ports")
	publicSSH := flag.Bool("public-ssh", false, "for -public-plan, -public-ports and -identity: the SSH listener may serve on the tarpit address (install.sh's LABREA_SSH=1, which moves the host's own sshd to the management address)")
	publicDNS := flag.String("public-dns", "", "for -public-plan and -identity: the public address DNS gives for the DC (-dns-dc-addr); the DNS listener may serve only with one (a private address breaks the delegation)")
	publicSiteTLS := flag.Bool("public-site-tls", false, "for -public-plan, -public-ports and -identity: the site serves HTTPS on tcp 443 of the tarpit address (-tls-listen; install.sh's LABREA_SITE_TLS=1), so the plan never gives 443 to vCenter, which then has no public port; -public-ports fails when no -tls-listen serves that port")
	publicPorts := flag.Bool("public-ports", false, "offline: print the ports the listener flags serve on -public-addr, the public pool's ports they leave unused there (install.sh drops those in nftables) and the served ports whose listener poses as a Windows host (install.sh gives their replies TTL 128), and exit; needs the -seed-file, -persona, -plugins and -enable-plugins the deployment runs with")
	seepL := flag.String("seep-listen", "", "serve seep sites on this private IP:PORT, e.g. 10.0.1.10:9443: customer web apps that relay their route misses here (docs/node-lure-design.md). Only the sites' egress addresses may reach it (a security group); any other peer gets no byte. Needs -seed-file, beside which each site's kit lives. The root key of the site keys is $LABREA_SEEP_KEY, else seep.key beside -seed-file, which La Brea makes at the first start that needs it; the variable wins when both exist. The status page edits -seep-sites; SIGHUP reloads it")
	seepSites := flag.String("seep-sites", "", "for -seep-listen: the sites, one per line: NAME@GEN PROFILE ADDR[,ADDR] DOMAIN[,DOMAIN] [dedicated] [hold-only|off], e.g. acme-www@1 quiet 198.51.100.7 acme.example.com: the site's egress addresses (one host each unless dedicated) and its public domains, which the feed never reports. PROFILE is quiet (credential sinks only) or bait (sinks and bait files; needs -domain-tld and -enable-plugins seep-bait). hold-only or off is the state the site's health check gives its app (on when neither is there). Empty: seep-sites beside -seed-file, made when missing")
	seepKit := flag.String("seep-kit", "", "offline: write seep site NAME@GEN's kit beside -seed-file (the key, certificate, pin and endpoint the site's app is set up with; the certificate is made once) and exit; needs $LABREA_SEEP_KEY or the seep.key beside -seed-file (the variable wins), and -seep-endpoint or the -seep-listen the service runs with (the status page makes kits too)")
	seepEndpoint := flag.String("seep-endpoint", "", "the IP:PORT the seep sites' apps connect to, which their kits name (-seep-kit and the status page): -seep-listen as the apps reach it. Empty: -public-ip (on EC2 the Elastic IP) with -seep-listen's port, else -seep-listen")
	floor := core.FloorFlag(core.DefaultLimits.Floor())
	flag.Var(&floor, "floor", fmt.Sprintf("no reply, error, reset or close on a tarpit listener comes sooner than this, with up to %g%% jitter on top: a Go duration above 0s and at most %v, e.g. 750ms or 1s", core.DefaultLimits.Jitter*100, core.FloorMax))
	var sensor core.SensorFlag
	flag.Var(&sensor, "sensor", fmt.Sprintf("this sensor's name, e.g. eu-west-1a: the sensor field of every telemetry event, and the threat intelligence feed's identity name (La Brea sensor NAME); printable characters, at most %d bytes. Empty (the default) adds neither", core.SensorMax))
	sandbox.MaybeChild() // a parser sandbox child never gets past this line
	flag.Parse()
	if *tld == "" { // containers and services pass these by environment
		*tld = os.Getenv("LABREA_DOMAIN_TLD")
	}
	if *dnsZone == "" {
		*dnsZone = os.Getenv("LABREA_DNS_ZONE")
	}
	// the status page's settings, over these flags. Only the service start tries the ones saved since
	// the last start. shortcut: a new offline mode must join this list, or its runs would mark them tried.
	offline := *buildIn != "" || *replay != "" || *dnsRecords || *showIdentity || *lure != "" || *feedExport != "" || *publicPlan || *publicPorts || *seepKit != ""
	settingsDir := ""
	if *seedFile != "" {
		settingsDir = filepath.Dir(*seedFile)
	}
	settings, err := core.LoadSettings(flag.CommandLine, settingsDir, !offline)
	if err != nil {
		log.Fatal(err)
	}
	if *buildIn != "" {
		found, err := content.Build(*buildIn, *buildMap, *buildOut)
		if err != nil {
			log.Fatal(err)
		}
		counts := map[string]int{}
		for _, f := range found {
			counts[f.Rule]++
			if f.Hash != "" {
				fmt.Printf("%-28s %-60s sha256:%s\n", f.Rule, f.Path, f.Hash)
			}
		}
		fmt.Printf("wrote %s: %v\n", *buildOut, counts)
		if _, err := world.Load(*buildOut); err != nil {
			fmt.Printf("not yet a loadable world (finish it by hand): %v\n", err)
		}
		return
	}

	// the tarpit listeners as the flags give them
	tarpit := func() core.ListenFlags {
		svcs, err := core.ParsePairs(*pluginL)
		if err != nil {
			log.Fatalf("-plugin-listen: %v", err)
		}
		return core.ListenFlags{Web: *listen, TLSWeb: *tlsListen, RDP: *rdpL, SSH: *sshL, DNS: *dnsL, DNSAddr: *dnsAddr, Plugins: svcs,
			Others: map[string]string{"smb": *smbL, "kerberos": *krbL, "ldap": *ldapL, "gc": *gcL, "winrm": *winrmL, "k8s-api": *k8sAPI, "kubelet": *kubelet}}
	}
	// siteTLS says the site serves HTTPS on tcp 443: the plan then keeps vCenter off that port
	siteTLS := func() bool {
		_, port, _ := net.SplitHostPort(*tlsListen)
		return *publicSiteTLS || port == "443"
	}
	listened := func() bool { // a tarpit listener flag is given
		on := false
		flag.Visit(func(f *flag.Flag) {
			on = on || slices.Contains([]string{"listen", "rdp-listen", "plugin-listen", "ssh-listen", "dns-listen"}, f.Name)
		})
		return on
	}
	// every -plugin-tls service is in -plugin-listen. -public-ports and -identity check it too, so
	// install.sh stops before the firewall and the restart when a re-plan drops a service -plugin-tls
	// names (the service would not start).
	var siteCert *core.CertFiles // the site's pair (-tls-cert, -tls-key), read by checkTLS
	checkTLS := func() {
		tlsFor, err := core.ParsePairs(*pluginTLS)
		if err != nil {
			log.Fatalf("-plugin-tls: %v", err)
		}
		svcs := tarpit().Plugins
		for _, name := range slices.Sorted(maps.Keys(tlsFor)) {
			if svcs[name] == "" {
				log.Fatalf("-plugin-tls: %s is not in -plugin-listen (remove its -plugin-tls entry)", name)
			}
		}
		// the same for the site's HTTPS, and no two listeners on one address and port (-tls-listen and
		// vcenter=<address>:443, for example): the start would fail at the second listener
		if *tlsListen != "" && (*cert == "" || *key == "") {
			log.Fatal("-tls-listen needs -tls-cert and -tls-key")
		}
		if err := tarpit().Conflict(); err != nil {
			log.Fatal(err)
		}
		// the site's pair loads, as this user: install.sh runs -public-ports and -identity as the
		// service's user before the restart, so a key it cannot read, or a key that does not match,
		// stops install.sh and public-start.sh with this line, not each start of the service
		if *cert != "" {
			cf, err := core.LoadCertFiles(*cert, *key, core.CertCheckEvery) // read again after a change: a renewal needs no restart
			if err != nil {
				log.Fatalf("-tls-cert %s and -tls-key %s: %v", *cert, *key, err)
			}
			siteCert = cf
		}
	}
	if *publicPorts { // install.sh runs it for the firewall: the flags' checks first, before the seed
		checkTLS()
		a, err := netip.ParseAddr(*publicAddr)
		if err != nil {
			log.Fatal("-public-ports needs -public-addr, the tarpit address")
		}
		if *publicSiteTLS && !slices.Contains(tarpit().Served(a.String()), core.PublicSvc{Name: core.SiteTLS, Port: 443}) {
			log.Fatalf("-public-site-tls: no -tls-listen serves %s", net.JoinHostPort(a.String(), "443"))
		}
	}
	if *publicPlan && *seedFile == "" {
		log.Fatal("-public-plan needs the -seed-file this deployment runs with: its seed chooses the plan")
	}

	core.BlockEgress()

	if *replay == "" { // a replay fixture names the shipped company, so it runs without a seed
		path := *seedFile
		// install.sh runs -public-ports as root to check LABREA_SITE_TLS=1, and reads only its exit
		// status. A seed made as root is a file the service cannot read, so run as root it makes none:
		// with no seed file, its Windows ports are a guess. Run as the service's user (public-start.sh,
		// install.sh's firewall file), it makes the seed as the service would.
		if *publicPorts && path != "" && os.Geteuid() == 0 && !exists(path) {
			log.Printf("warning: no seed file %s: -public-ports run as root makes none, so its windows-tcp and windows-udp are a guess", path)
			path = ""
		}
		seed, err := salt.Load(path)
		if err != nil {
			log.Fatal(err)
		}
		salt.Set(seed)
		if *seedFile == "" {
			log.Printf("warning: no -seed-file: this start is a new company; a returning attacker will notice")
		}
	}
	world.PublicTLD = strings.TrimPrefix(*tld, ".")
	world.DNSZone = *dnsZone
	world.Phone = *phone
	if *seedFile != "" { // the generated hosts the zone has given away live beside the seed
		world.DNSHostsFile = filepath.Join(filepath.Dir(*seedFile), "dns-hosts")
	}
	if *enable != "" {
		core.EnablePlugins = strings.Split(*enable, ",")
	}
	p, err := core.LoadPersona(*persona, *plugins)
	if err != nil {
		log.Fatal(err)
	}
	// the seed's public plan, with SSH and DNS on offer as the flags say: -public-ssh and
	// -public-dns (install.sh's), or the listeners serving them; vCenter not on offer with the site's
	// HTTPS on 443 (-public-site-tls, or -tls-listen on that port). A service on offer that the plan
	// leaves out changes nothing (PlanPublic), so the listener flags install.sh wrote give its plan.
	planned := func() []core.PublicSvc {
		return p.PublicPlan(salt.Key(core.PublicPlanKey), *publicSSH || *sshL != "", core.PublicDNSOK(*publicDNS) || *dnsL != "", siteTLS())
	}
	if *publicPorts { // after the persona: it says which listeners pose as Windows hosts (windows-tcp=, windows-udp=)
		a := netip.MustParseAddr(*publicAddr).String()
		lf := tarpit()
		tcp, udp, dropTCP, dropUDP := core.PublicPorts(lf, a, *publicSSH)
		winTCP, winUDP := p.PublicWindows(lf, a)
		fmt.Printf("tcp=%s\nudp=%s\ndrop-tcp=%s\ndrop-udp=%s\nwindows-tcp=%s\nwindows-udp=%s\n", core.PortList(tcp), core.PortList(udp),
			core.PortList(dropTCP), core.PortList(dropUDP), core.PortList(winTCP), core.PortList(winUDP))
		return
	}
	// after -public-ports: its root run in install.sh makes no file the service would then not open
	var out io.Writer = os.Stdout
	if *telPath != "-" {
		f, err := os.OpenFile(*telPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			log.Fatal(err)
		}
		defer f.Close()
		out = f
	}
	tel := core.NewTelemetry(out)

	if *publicPlan {
		a, err := netip.ParseAddr(*publicAddr)
		if err != nil {
			log.Fatal("-public-plan needs -public-addr, the tarpit address")
		}
		dns := *publicDNS
		if dns != "" && !core.PublicDNSOK(dns) {
			log.Printf("DNS listener off: %s is not a public address (install.sh: LABREA_DNS_ADDR=<public address>, on EC2 the Elastic IP)", dns)
			dns = ""
		}
		plan := p.PublicPlan(salt.Key(core.PublicPlanKey), *publicSSH, dns != "", *publicSiteTLS)
		fmt.Printf("flags=%s\nservices=%s\n", strings.Join(core.PublicListen(plan, a.String(), dns).Args(), " "), core.PublicLine(plan))
		if dns != "" { // install.sh writes it as -public-ip whatever the plan: the sensor's own address, kept out of the feed
			fmt.Printf("public-ip=%s\n", dns)
		}
		return
	}
	checkTLS()
	var asn *core.ASNTable // read before -identity too, so that install.sh's -identity run checks it
	if *asnDB != "" {
		if asn, err = core.LoadASN(*asnDB); err != nil {
			log.Fatal(err)
		}
		log.Printf("ASN table %s: %d ranges", *asnDB, asn.Rows())
	}
	if *showIdentity {
		g := p.Generated()
		if g == nil {
			log.Fatal("the persona has no identity block")
		}
		fmt.Printf("brand     %s (initials %s)\ndomain    %s (AD domain %s)\naddresses %v\npartners  %v\npeople    %v\nhosts     %v\ndates     %d days earlier\n", g.Brand, g.Initials, g.Domain, g.AD, g.Nets, g.Partners, g.People, g.Hosts, g.DateShift)
		if len(g.World) > 0 {
			fmt.Println("world     the hosts and services this seed chose:")
			for _, l := range g.World {
				fmt.Println("  " + l)
			}
		}
		plan := planned()
		fmt.Println("public    the services this seed serves on the tarpit address (-public-plan), and the host each poses as:")
		for _, l := range p.PublicPlanLines(plan) {
			fmt.Println("  " + l)
		}
		if served := tarpit().Served(""); listened() && core.PublicDiffers(plan, served) {
			fmt.Printf("  the listener flags serve another set: %s (written by hand, or before the plan; install.sh with LABREA_PUBLIC_REPLAN=1 writes the plan)\n", core.PublicLine(served))
		}
		if w := g.Warning(*seedFile != ""); w != "" {
			fmt.Println(w)
		}
		if *showWorlds > 0 {
			l, err := core.NewServer(p, nil).WorldList(*showWorlds)
			if err != nil {
				log.Fatal(err)
			}
			fmt.Println("inside the maze:")
			for _, w := range l {
				fmt.Println("  " + w)
			}
		}
		return
	}
	lureKey := []byte(os.Getenv("LABREA_LURE_KEY")) // the status page makes kits whenever it is set
	if (*lure != "" || *lures != "") && len(lureKey) < core.LureKeyMin {
		log.Fatalf("lures need $LABREA_LURE_KEY, at least %d characters", core.LureKeyMin)
	}
	if *lures != "" && *seedFile == "" {
		log.Fatal("-lures needs the -seed-file the kits were made with: they name its accounts")
	}
	// siteURL is the site's public base URL at host, as a lure kit and seep bait name it: https on
	// -tls-listen's port (443 gives no port in the URL) when the certificate names host, else http on
	// tcp 80, the plain site on -listen (La Brea serves one certificate, so a host outside its names
	// gets no https URL); else https with -tls-cert, which is taken to be on 443 (-listen's port is
	// not read, as compose maps host 80 to the container's 8080, and there is no plain site); else
	// http on tcp 80, the plan's site port.
	siteURL := func(host string) string {
		if _, port, err := net.SplitHostPort(*tlsListen); err == nil {
			if siteCert == nil || !siteCert.Covers(host) {
				return "http://" + host
			}
			if port == "443" {
				return "https://" + host
			}
			return "https://" + net.JoinHostPort(host, port)
		}
		if *cert != "" {
			return "https://" + host
		}
		return "http://" + host
	}
	// makeLure makes lure kit name for host, for -lure and the status page
	makeLure := func(name, host string) (*core.LureKit, error) {
		if !core.LureName.MatchString(name) {
			return nil, fmt.Errorf("lure %q: use lowercase letters, digits and -", name)
		}
		if *seedFile == "" {
			return nil, errors.New("a lure needs the -seed-file this deployment runs with: the kit names its company")
		}
		if err := core.LureHost(host); err != nil {
			return nil, err
		}
		sh, port := "", ""
		if *sshL != "" {
			if sh = *sshHost; sh == "" {
				sh = p.DBHost()
			}
			var err error
			if _, port, err = net.SplitHostPort(*sshL); err != nil {
				return nil, err
			}
		}
		svcL, err := core.ParsePairs(*pluginL)
		if err != nil {
			return nil, fmt.Errorf("-plugin-listen: %v", err)
		}
		svcTLS, err := core.ParsePairs(*pluginTLS)
		if err != nil {
			return nil, fmt.Errorf("-plugin-tls: %v", err)
		}
		urls, err := core.LureURLs(svcL, svcTLS, host) // each service's address as the lure host serves it: the planned port
		if err != nil {
			return nil, err
		}
		k, err := p.Lure(lureKey, name, host, sh, port, urls)
		if err != nil {
			return nil, err
		}
		// the back office is on the site's public port: tcp 80 in the plan (an installed host's -listen,
		// compose's 80 port line), or the site's HTTPS (siteURL)
		k.SiteAt(siteURL(host))
		return k, nil
	}
	if *lure != "" {
		k, err := makeLure(*lure, *lureHost)
		if err != nil {
			log.Fatal(err)
		}
		dir := *lureOut
		if dir == "" {
			dir = "lure-" + *lure
		}
		if err := core.WriteLureKit(dir, k); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("wrote lure kit %s to %s: read %s/README.txt, then run La Brea with -lures %s\n", *lure, dir, dir, *lure)
		return
	}
	if *dnsRecords {
		ip, err := netip.ParseAddr(*publicIP)
		if err != nil || !ip.Is4() {
			log.Fatal("-dns-records needs -public-ip, the IPv4 address La Brea is reached on")
		}
		if w := p.Generated().Warning(*seedFile != ""); w != "" {
			fmt.Println("; " + w)
		}
		if !listened() { // no listener flags: what every listener would need
			fmt.Println("; No listener flags given: these records hold the AD zone's delegation; with the deployment's flags ($LABREA_FLAGS) only the names of the services they serve.")
			fmt.Print(p.PublicZone(ip.String()))
			return
		}
		// the names of the services the listener flags serve: the site's always, the AD zone's
		// delegation only with the DNS listener
		fmt.Print(p.PublicZoneFor(ip.String(), tarpit().Served("")))
		return
	}
	var seepKey []byte
	seepEP := *seepEndpoint  // the IP:PORT the sites' apps connect to, which their kits name
	seepLoad := *seepL != "" // load the sites; an offline run that finds no sites file has none
	if *seepKit != "" || *seepL != "" {
		if *seedFile == "" {
			log.Fatal("-seep-kit and -seep-listen need the -seed-file this deployment runs with: the sites' certificates live beside it")
		}
		dir := filepath.Dir(*seedFile)
		// only the service makes the sites file and seep.key: run as root, an offline mode (-seep-kit,
		// -feed-export) would leave a file the service cannot read
		if seepLoad && *seepSites == "" {
			path, made, err := core.SeepSitesFile(dir, !offline)
			if err != nil {
				log.Fatal(err)
			}
			if made {
				log.Printf("seep: made the sites file %s", path)
			}
			flag.Set("seep-sites", path) // the status page shows the file in use
		}
		seepLoad = seepLoad && (!offline || exists(*seepSites))
		if seepLoad || *seepKit != "" {
			var note string
			if seepKey, note, err = core.SeepRootKey(os.Getenv("LABREA_SEEP_KEY"), dir, !offline); err != nil {
				log.Fatal(err)
			}
			if note != "" {
				log.Print(note)
			}
		}
		if seepEP == "" && *seepL != "" { // -public-ip with the listener's port, else the listener itself
			seepEP = *seepL
			if _, port, err := net.SplitHostPort(*seepL); err == nil && *publicIP != "" {
				seepEP = net.JoinHostPort(*publicIP, port)
			}
		}
	}
	if *seepKit != "" {
		site, err := core.SeepKit(seepKey, *seepKit, seepEP, filepath.Dir(*seedFile))
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("wrote seep site %s to %s: give it to the site's app, add %s to -seep-sites, then send La Brea SIGHUP\n", *seepKit, site, *seepKit)
		return
	}
	iocPath := ""
	if *seedFile != "" { // the feed's store lives beside the seed too, so the feed survives restarts
		iocPath = filepath.Join(filepath.Dir(*seedFile), "iocs.json")
	}
	iocs, err := core.LoadIOCs(iocPath, p)
	if err != nil {
		log.Fatalf("feed store: %v (move it aside to start a new one)", err)
	}
	if err := iocs.SetTLP(*feedTLP); err != nil {
		log.Fatal(err)
	}
	iocs.Sensor = string(sensor) // before -feed-export: its bundle names the sensor too

	own := []string{*dnsAddr, *publicIP} // the tarpit's own addresses
	for _, l := range []string{*listen, *tlsListen, *sshL, *smbL, *krbL, *ldapL, *gcL, *dnsL, *rdpL, *winrmL, *k8sAPI, *kubelet, *seepL} {
		if h, _, err := net.SplitHostPort(l); err == nil {
			own = append(own, h)
		}
	}
	opNets, err := core.OperatorNets(*operatorNets, own)
	if err != nil {
		log.Fatalf("-operator-nets: %v", err)
	}
	iocs.PruneOperator(opNets) // once: what an older version recorded of the operator's tests
	opList := make([]string, len(opNets))
	for i, p := range opNets {
		opList[i] = p.String()
	}
	if len(opList) > 0 { // a second guard: the feed never reports the operator either
		log.Printf("operator addresses: %s", strings.Join(opList, ", "))
		own = append(own, opList...)
	}
	if err := iocs.SetIgnore(strings.Join(append(slices.Clone(own), *feedIgnore), ",")); err != nil {
		log.Fatal(err)
	}
	// a value holding one of these addresses names the sensor: never an IOC. The sensor's own come
	// before -feed-ignore's, so a long -feed-ignore never pushes them out.
	iocs.SetSelf(own, *feedIgnore)
	// the seep sites: their addresses stay out of own, so they never reach SetSelf
	loadSeep := func() (*core.SeepSites, error) {
		return core.LoadSeep(*seepSites, filepath.Dir(*seedFile), seepKey, opNets)
	}
	var seepG *core.SeepSites
	if seepLoad {
		if seepG, err = loadSeep(); err != nil {
			log.Fatal(err)
		}
		if err := iocs.SetIgnore(seepG.Ignore()); err != nil {
			log.Fatal(err)
		}
	}

	iocs.Fresh = 30 * time.Second // a platform paging through the feed reads one build
	iocs.ASN = asn                // the feed's AS data, and the AS scope of the cluster rules
	if *feedExport != "" {
		if *seedFile == "" {
			log.Fatal("-feed-export needs the -seed-file whose feed store it reads")
		}
		b, err := iocs.Bundle()
		if err == nil {
			err = os.WriteFile(*feedExport, b, 0o600)
		}
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("wrote the feed (%d objects) to %s\n", len(iocs.Feed()), *feedExport)
		return
	}
	if w := p.Generated().Warning(*seedFile != ""); w != "" && (*dnsL != "" || *dnsZone != "") {
		log.Print(w + " (-dns-listen and -dns-zone answer for it)")
	} else if w != "" && world.Reserved(p.Generated().Domain) {
		log.Print(w)
	}
	if *dnsL != "" { // resolvers on the internet follow the DC's name back to this address
		dc := *dnsAddr
		if dc == "" {
			dc, _, _ = net.SplitHostPort(*dnsL)
		}
		if a, err := netip.ParseAddr(dc); err == nil && (a.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(a)) {
			log.Printf("warning: DNS gives the DC's name the private address %s: resolvers on the internet cannot follow it back; set -dns-dc-addr to the public address", dc)
		}
	}
	tel.Tags = map[string]any{"persona": p.Name}
	if sensor != "" {
		tel.Tags["sensor"] = string(sensor)
	}
	if *exportURL != "" {
		if err := tel.Export(*exportURL, os.Getenv("LABREA_EXPORT_TOKEN")); err != nil {
			log.Fatal(err)
		}
	}
	if *hookURL != "" {
		if err := tel.Webhook(*hookURL, os.Getenv("LABREA_WEBHOOK_TOKEN"), strings.Split(*hookEvents, ",")); err != nil {
			log.Fatal(err)
		}
		if sec := os.Getenv("LABREA_WEBHOOK_SECRET"); sec != "" {
			tel.SignWebhook(sec)
		}
		switch *hookFormat {
		case "json", "text", "teams":
		case "pagerduty":
			tel.HookKey = os.Getenv("LABREA_WEBHOOK_TOKEN") // the integration's routing key goes in the body
		default:
			log.Fatalf("-webhook-format: %q is not json, text, pagerduty or teams", *hookFormat)
		}
		tel.HookFormat = *hookFormat
		if *exportURL != "" && outbound.Host(*exportURL) != outbound.Host(*hookURL) {
			log.Printf("warning: export and webhook go to different hosts; the firewall must allow both (deploy/nftables.conf)")
		}
	}
	if *spool != "" {
		if err := tel.Spool(*spool); err != nil {
			log.Fatal(err)
		}
	}
	var store atomic.Pointer[core.TrackerStore]  // set once the tracker is loaded; the handler may run before
	var answers atomic.Pointer[core.AnswerCache] // the shared model answers, set with it
	go func() {
		c := make(chan os.Signal, 1)
		signal.Notify(c, os.Interrupt, syscall.SIGTERM)
		<-c
		tel.Flush(5 * time.Second)
		if st := store.Load(); st != nil {
			st.Save() // logs its own error
		}
		if ac := answers.Load(); ac != nil {
			ac.Save() // logs its own error
		}
		if err := iocs.Save(); err != nil {
			log.Printf("feed store: %v", err)
		}
		os.Exit(0)
	}()
	if err := p.SetPublicPorts(tarpit().Plugins); err != nil { // before the self-tests and any session
		log.Fatal(err)
	}
	if *sshL != "" && *sshKey != "" { // before the server, the sandbox and any listener: every host key comes from this seed
		if err := core.SSHKeyFile(*sshKey); err != nil {
			log.Fatal(err)
		}
	}
	s := core.NewServer(p, tel)
	if err := s.Lim.SetFloor(time.Duration(floor)); err != nil { // before any listener or world takes s.Lim
		log.Fatalf("-floor: %v", err)
	}
	log.Print(s.Lim.FloorLine())
	s.SetWorldsMax(*worldsMax)
	if *sshL != "" { // the site's .env names the SSH listener's host and port
		if s.SSHHost = *sshHost; s.SSHHost == "" {
			s.SSHHost = p.DBHost()
		}
		if _, s.SSHPort, err = net.SplitHostPort(*sshL); err != nil {
			log.Fatalf("-ssh-listen: %v", err)
		}
	}
	s.Settings, s.Flags = settings, flag.CommandLine
	if len(lureKey) >= core.LureKeyMin && *seedFile != "" {
		s.Lure = makeLure
	}
	s.PublicURLs = func(host string) (string, map[string]string) { // seep bait's addresses: a lure kit's (makeLure)
		svcL, _ := core.ParsePairs(*pluginL) // checked at start
		svcTLS, _ := core.ParsePairs(*pluginTLS)
		urls, _ := core.LureURLs(svcL, svcTLS, host)
		return siteURL(host), urls
	}
	if os.Getenv("INVOCATION_ID") != "" || exists("/.dockerenv") || exists("/run/.containerenv") { // systemd or a container starts it again
		s.Restart = func() { syscall.Kill(os.Getpid(), syscall.SIGTERM) } // the SIGTERM handler saves state first
	}
	if *lures != "" {
		s.T.LureKey, s.T.Lures = lureKey, strings.Split(*lures, ",")
		for _, n := range s.T.Lures {
			if !core.LureName.MatchString(n) {
				log.Fatalf("-lures: %q: use lowercase letters, digits and -", n)
			}
		}
		log.Printf("accepting the credentials of lure kits %v", s.T.Lures)
	}
	s.RegisterCanaries() // the plug-ins' canaries; sealed ones need the seed, set above
	if s.Pool, err = sandbox.Start(4, 3*time.Second); err != nil {
		log.Printf("parser sandbox unavailable, plug-ins that need it will be refused: %v", err)
	} else if *crashDir != "" {
		if err := os.MkdirAll(*crashDir, 0o700); err != nil {
			log.Fatal(err)
		}
		s.Pool.CrashDir = *crashDir
	}
	if *seedFile != "" { // the admin page's model settings live beside the seed, and win over the model flags
		s.ModelFile = filepath.Join(filepath.Dir(*seedFile), "model.json")
	}
	saved, savedErr := s.LoadModelSettings()
	if *modelURL != "" {
		cfg := model.Config{URL: *modelURL, Model: *modelName, API: *modelAPI, KeyHeader: *modelKeyHeader, Body: *modelBody}
		if s.Model, err = model.Setup(cfg, os.Getenv); err != nil {
			log.Fatal(err)
		}
		if saved != "" {
			log.Printf("model flags not in use: %s; the settings saved on the admin page apply", s.Model.Started())
		} else {
			log.Printf("shell model fallback on: %s", s.Model.Started())
		}
	}
	if savedErr != nil {
		log.Printf("warning: the model settings saved on the admin page are not used: %v; the model flags apply", savedErr)
	} else if saved != "" {
		log.Print(saved)
	}
	for _, r := range s.SelfTest() {
		log.Print(r)
	}
	if *replay != "" {
		f, err := core.LoadFixture(*replay)
		if err != nil {
			log.Fatal(err)
		}
		res, err := s.Replay(f.Steps)
		for _, r := range res {
			fmt.Printf("%3d  %-70s %4d  stage %d\n", r.Step, r.What, r.Status, r.Stage)
		}
		tel.Flush(5 * time.Second)
		if err != nil {
			log.Fatalf("replay %s: %v", f.Name, err)
		}
		fmt.Printf("replay %s: %d steps, all expectations met\n", f.Name, len(res))
		return
	}
	if len(s.Enabled()) == 0 {
		log.Fatal("no plug-in passed its tests")
	}
	s.T.SetOperatorNets(opNets) // before the tracker loads (it recomputes the operator flag) and before any listener
	s.T.IOC = iocs              // after the self-tests and any replay, which feed nothing
	if *seedFile != "" {        // the tracker's adversaries survive a restart, beside the feed's store
		st := core.NewTrackerStore(filepath.Join(filepath.Dir(*seedFile), "tracker.jsonl"), s.T)
		st.Load()
		s.Store = st
		store.Store(st)
		go st.Run(nil)
		// the model's answers too, so a command prints the same to every visitor after a restart
		ac := s.SharedAnswers()
		ac.Load(filepath.Join(filepath.Dir(*seedFile), "answers.jsonl"))
		answers.Store(ac)
		go ac.Run(nil)
	}
	s.SetSeepSites(seepG) // with seep off (nil), this withdraws what earlier seep sites showed
	if *feedPush != "" {
		if s.Push, err = iocs.NewFeedPush(*feedPush, os.Getenv("LABREA_FEED_PUSH_USER"), os.Getenv("LABREA_FEED_PUSH_PASSWORD"), os.Getenv("LABREA_FEED_PUSH_TOKEN")); err != nil {
			log.Fatal(err)
		}
		go s.Push.Run()
		log.Printf("feed push: to %s every %v", outbound.Host(*feedPush), core.FeedPushEvery)
	}
	otxFile := ""
	if *seedFile != "" { // the key the status page saves for the 0-Day check lives beside the seed, as its model settings do
		otxFile = filepath.Join(filepath.Dir(*seedFile), "otx.json")
	}
	if s.OTX, err = iocs.NewOTX(*otxURL, os.Getenv("LABREA_OTX_KEY"), otxFile, tel); err != nil {
		log.Fatal(err)
	}
	if err := s.OTX.LoadSettings(); err != nil {
		log.Printf("warning: the OTX setting saved on the status page is not used: %v; $LABREA_OTX_KEY applies", err)
	}
	log.Print(s.OTX.Started())
	go s.OTX.Run() // it queues the adversaries whose lookup was pending at the last stop
	log.Printf("persona %s serving plug-ins %v on %s", p.Name, s.Enabled(), *listen)

	go func() {
		for range time.Tick(10 * time.Minute) {
			s.T.Sweep()
		}
	}()

	var up []core.Listening // for the admin page
	server := func(addr string, h http.Handler) *http.Server {
		return &http.Server{
			Addr:              addr,
			Handler:           core.BodyDeadline(h),
			ConnState:         s.ConnState,
			ReadHeaderTimeout: 30 * time.Second, // the tarpit holds connections; attackers don't get to hold ours
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    64 << 10,
		}
	}
	for _, l := range []struct {
		name, addr string
		kubelet    bool
	}{{"k8s-api", *k8sAPI, false}, {"kubelet", *kubelet, true}} {
		if l.addr == "" {
			continue
		}
		cl := p.Cluster()
		if cl == nil || !slices.Contains(s.Enabled(), "kubernetes") {
			log.Fatalf("-%s-listen needs a world cluster and the kubernetes plug-in serving", l.name)
		}
		cert, err := core.KubeTLS(cl, l.kubelet)
		if err != nil {
			log.Fatal(err)
		}
		ls := server(l.addr, s.Listener(l.name))
		cfg := s.TLSConfig() // the TLS front does the handshake; ls.TLSConfig stays nil, so Serve still speaks h2
		cfg.Certificates = []tls.Certificate{cert}
		cfg.NextProtos = []string{"h2", "http/1.1"}
		ln, err := net.Listen("tcp", l.addr)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("%s listening on %s", l.name, l.addr)
		up = append(up, core.Listening{Name: l.name, Addr: l.addr})
		go func() { log.Fatal(ls.Serve(s.TLSListener(s.Floor(s.Steady(l.name, ln)), cfg, l.name, true))) }()
	}
	if *smbL+*krbL+*ldapL+*gcL+*dnsL+*rdpL+*winrmL != "" && !s.ADEnabled() {
		log.Fatal("-smb-listen, -kerberos-listen, -ldap-listen, -gc-listen, -dns-listen, -rdp-listen and -winrm-listen need a world domain, the sandbox and the active-directory plug-in serving")
	}
	raw := func(name, addr string, serveFn func(net.Listener) error) {
		if addr == "" {
			return
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("%s listening on %s", name, addr)
		up = append(up, core.Listening{Name: name, Addr: addr})
		go func() { log.Fatal(serveFn(s.Floor(s.Steady(name, ln)))) }()
	}
	svcL, err := core.ParsePairs(*pluginL)
	if err != nil {
		log.Fatalf("-plugin-listen: %v", err)
	}
	svcTLS, _ := core.ParsePairs(*pluginTLS) // checked before -identity
	for _, name := range slices.Sorted(maps.Keys(svcL)) {
		if !slices.Contains(s.Services(), name) {
			log.Fatalf("-plugin-listen: no serving plug-in has a service %q (serving: %v; a plug-in that failed its tests or needs the sandbox is not)", name, s.Services())
		}
		var cfg *tls.Config
		if ck := svcTLS[name]; ck != "" {
			cert, key, _ := strings.Cut(ck, ":")
			kp, err := tls.LoadX509KeyPair(cert, key)
			if err != nil {
				log.Fatalf("-plugin-tls %s: %v", name, err)
			}
			cfg = s.TLSConfig()
			cfg.Certificates = []tls.Certificate{kp}
		} else {
			cfg = s.ServiceTLS(name) // a TLS service without a certificate given: its host's own
		}
		raw(name, svcL[name], func(ln net.Listener) error {
			if cfg != nil {
				ln = s.TLSListener(ln, cfg, name, false)
			}
			return s.ServePlugin(name, ln)
		})
	}
	raw("smb", *smbL, s.ServeSMB)
	raw("ldap", *ldapL, s.ServeLDAP)
	raw("gc", *gcL, s.ServeLDAP)
	raw("dns", *dnsL, func(ln net.Listener) error {
		pc, err := net.ListenPacket("udp", *dnsL)
		if err != nil {
			return err
		}
		return s.ServeDNS(ln, pc, *dnsAddr)
	})
	raw("kerberos", *krbL, func(ln net.Listener) error {
		pc, err := net.ListenPacket("udp", *krbL)
		if err != nil {
			return err
		}
		return s.ServeKerberos(ln, pc)
	})
	if *rdpL != "" {
		if _, err := p.RDPTLS(); err != nil { // fail at start; each connection asks again, so a renewal needs no restart
			log.Fatal(err)
		}
		raw("rdp", *rdpL, func(ln net.Listener) error { return s.ServeRDP(ln, p.RDPTLS) })
	}
	if *sshL != "" {
		if s.Pool == nil {
			log.Fatal("-ssh-listen needs the sandbox")
		}
		h := s.SSHHost
		ln, err := net.Listen("tcp", *sshL)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("ssh listening on %s as %s", *sshL, h)
		up = append(up, core.Listening{Name: "ssh as " + h, Addr: *sshL})
		go func() { log.Fatal(s.ServeSSH(s.Floor(s.Steady("ssh", ln)), h)) }()
	}
	if *winrmL != "" {
		ws := server(*winrmL, s.Listener("winrm"))
		ln, err := net.Listen("tcp", *winrmL)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("winrm listening on %s", *winrmL)
		up = append(up, core.Listening{Name: "winrm", Addr: *winrmL})
		go func() { log.Fatal(ws.Serve(s.Floor(s.Steady("winrm", ln)))) }()
	}
	if *seepL != "" {
		ln, err := net.Listen("tcp", *seepL) // fails the start before settings.Started, so a bad -seep-listen saved on the page is dropped
		if err != nil {
			log.Fatal(err)
		}
		_, port, _ := net.SplitHostPort(*seepL)
		// SIGHUP and the status page's sites editor reload the sites the same way, one at a time
		s.SeepAdmin = &core.SeepAdmin{Sites: *seepSites, Dir: filepath.Dir(*seedFile), Key: seepKey, Ops: opNets, Endpoint: seepEP, Port: port,
			Reload: func() (*core.SeepSites, error) {
				g, err := loadSeep()
				if err == nil {
					err = iocs.SetIgnore(g.Ignore())
				}
				if err != nil {
					return nil, err
				}
				s.SetSeepSites(g) // requests in flight finish under the sites they came in with
				return g, nil
			}}
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP) // before the log line that says the listener is up: unhandled, SIGHUP ends the process
		go func() {
			for range hup {
				g, err := s.ReloadSeep()
				if err != nil {
					log.Printf("seep sites reload: %v; the sites in use stay", err)
					continue
				}
				log.Printf("seep sites reloaded: %v", g)
			}
		}()
		log.Printf("seep listening on %s for sites %v", *seepL, seepG)
		up = append(up, core.Listening{Name: "seep", Addr: *seepL})
		go func() { log.Fatal(s.ServeSeep(ln)) }()
	}
	srv := server(*listen, s)
	srv.Handler = s.HTTPFront("web", srv.Handler) // OPTIONS * closes, as net/http's own 200 is a Go tell
	srv.DisableGeneralOptionsHandler = true
	srv.ConnContext = core.TLSStateContext // r.TLS under the IIS rewriter
	var webTLS *tls.Config                 // the site's HTTPS: on -tls-listen when that is set, else on -listen
	if siteCert != nil {                   // -tls-cert, read by checkTLS
		webTLS = s.TLSConfig()
		webTLS.GetCertificate = siteCert.GetCertificate
		log.Printf("web TLS certificate %s: %s", *cert, siteCert.Line())
	}
	// the site's listeners: -listen, and -tls-listen beside it. serveWeb gives each the same path: the
	// floor, accept errors, the TLS front with its events and JA4 when cfg is set, and the IIS
	// rewriter (ServeIIS). Both are the service "web" in telemetry, as one site.
	listenWeb := func(name, addr string) net.Listener {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			log.Fatal(err)
		}
		up = append(up, core.Listening{Name: name, Addr: addr})
		return ln
	}
	serveWeb := func(ln net.Listener, cfg *tls.Config) error {
		return s.ServeIIS(s.Floor(s.Steady("web", ln)), srv, cfg)
	}
	ln, listenTLS := listenWeb("web", *listen), webTLS
	var tlsLn net.Listener
	if *tlsListen != "" {
		tlsLn, listenTLS = listenWeb("web https", *tlsListen), nil // -listen stays plain HTTP
		log.Printf("web https listening on %s", *tlsListen)
	}
	served := tarpit().Served("")
	if plan := planned(); *seedFile != "" && core.PublicDiffers(plan, served) {
		log.Printf("public services: %s; not the seed's plan (%s): listener flags written by hand, or before the plan", core.PublicLine(served), core.PublicLine(plan))
	} else {
		log.Printf("public services: %s", core.PublicLine(served))
	}
	if *adminL != "" {
		tok := os.Getenv("LABREA_ADMIN_TOKEN")
		if len(tok) < 16 {
			log.Fatal("-admin-listen needs $LABREA_ADMIN_TOKEN, at least 16 characters")
		}
		warn, err := core.CheckAdminAddr(*adminL, up)
		if err != nil {
			log.Fatal(err)
		}
		if warn != "" {
			log.Printf("warning: %s", warn)
		}
		feedTok := os.Getenv("LABREA_FEED_TOKEN")
		if feedTok != "" && len(feedTok) < 16 {
			log.Fatal("$LABREA_FEED_TOKEN must be at least 16 characters")
		}
		as := &http.Server{Addr: *adminL, Handler: s.Admin(tok, feedTok, &up), ReadHeaderTimeout: 10 * time.Second}
		aln, err := net.Listen("tcp", *adminL)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("admin status page on http://%s", *adminL)
		if feedTok != "" {
			log.Printf("threat intelligence feed: TAXII 2.1 at http://%s/taxii2/, collection %s; STIX bundle at http://%s/stix/bundle.json", *adminL, iocs.CollectionID(), *adminL)
		}
		go func() { log.Fatal(as.Serve(s.Steady("admin", aln))) }()
	} else if os.Getenv("LABREA_FEED_TOKEN") != "" {
		log.Print("warning: $LABREA_FEED_TOKEN is set but -admin-listen is not: the feed is served on the admin listener only")
	}
	// every listener is up, the status page's too: a saved -seep-listen that shares its address
	// (CheckAdminAddr) has stopped the start before this, so the start after drops it
	if err := settings.Started(); err != nil {
		log.Printf("settings: %v", err)
	}
	if tlsLn != nil {
		go func() { log.Fatal(serveWeb(tlsLn, webTLS)) }()
	}
	log.Fatal(serveWeb(ln, listenTLS))
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }
