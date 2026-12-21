package world

import (
	"embed"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"labrea/internal/shell"
	"labrea/internal/winshell"
)

// Source repositories on generated hosts: working copies with the git folder a clone and its
// owner's months of work leave, and the files of one of a few kinds of service, each written as
// one of the ways real teams write them.

//go:embed gitskel/hooks/*.sample
var gitHooks embed.FS

const gitExclude = "# git ls-files --others --exclude-from=.git/info/exclude\n# Lines that start with '#' are comments.\n# For a project mostly in C, the following would be a good set of\n# exclude patterns (uncomment them if you want to use them):\n# *.[oa]\n# *~\n"

// gitSkeleton is what git init leaves in a git folder: its description, info/exclude and the sample hooks.
func gitSkeleton(put func(p, d, mode string), dir string) {
	put(dir+"/description", "Unnamed repository; edit this file 'description' to name the repository.\n", "0644")
	put(dir+"/info/exclude", gitExclude, "0644")
	ents, _ := gitHooks.ReadDir("gitskel/hooks")
	for _, e := range ents {
		b, _ := gitHooks.ReadFile("gitskel/hooks/" + e.Name())
		put(dir+"/hooks/"+e.Name(), string(b), "0755")
	}
}

// mazeRepoNames are this deployment's share of a role's repositories: most of them, so two
// deployments of a persona do not run the same set.
func (w *World) mazeRepoNames(repos []string) []string {
	if len(repos) < 4 {
		return repos
	}
	return sample(w, repos, max(3, len(repos)*3/4), "repos "+strings.Join(repos, ","))
}

// mazePeople are the company's people (the AD's users with a first and last name), those in groups first.
func (w *World) mazePeople(groups ...string) []winshell.DomainUser {
	if w.AD == nil {
		return nil
	}
	var in, rest []winshell.DomainUser
	for _, u := range w.AD.Users {
		if f := strings.Fields(u.Full); len(f) != 2 || strings.ContainsAny(u.Full, "()") || strings.HasPrefix(u.Name, "svc") || strings.HasPrefix(u.Name, "adm") {
			continue
		}
		if slices.ContainsFunc(u.Groups, func(g string) bool { return slices.Contains(groups, g) }) {
			in = append(in, u)
		} else {
			rest = append(rest, u)
		}
	}
	return append(in, rest...)
}

// gitIdent is a developer's git identity: a person of the company with their company address, or
// a made-up one where the persona has nobody.
func (w *World) gitIdent(f fake) string {
	dom := strings.ToLower(w.Domain)
	if dom == "" && w.AD != nil {
		dom = strings.ToLower(w.AD.DNS)
	}
	if ps := w.mazePeople("Engineering", "IT", "Developers", "DevOps"); len(ps) > 0 {
		u := ps[f.r.Intn(min(len(ps), 3))] // engineers, else whoever
		fs := strings.Fields(u.Full)
		return fmt.Sprintf("%s <%s.%s@%s>", u.Full, strings.ToLower(fs[0]), strings.ToLower(fs[1]), dom)
	}
	p := w.mazeNamePools()
	fn, ln := f.pick(p.first), f.pick(p.last)
	return fmt.Sprintf("%s %s <%s.%s@%s>", fn, ln, strings.ToLower(fn), strings.ToLower(ln), dom)
}

var commitMsgs = []string{"Add health endpoint", "Bump dependencies", "Rotate config for prod", "Add audit logging", "Tidy logging", "WIP", "wip", "fix build", "Update README",
	"Add retries to DB connect", "Move config to env", "Lower log level in prod", "Pin base image", "Remove dead code", "Use connection pool", "Fix flaky test", "Bump go version",
	"Add metrics endpoint", "fix typo", "Fix typo in error message", "Handle empty response", "Add request id to logs", "Increase timeout", "Revert last change", "cleanup",
	"Add pagination", "Fix NPE when customer has no address", "Add index on created_at", "Migrate to new logger", "Add dockerfile", "Update CI config", "Fix lint",
	"Address review comments", "Refactor config loading", "Add integration tests", "Drop unused column", "Add migration", "Fix date parsing for BST", "Make batch size configurable",
	"Rename env vars", "Add graceful shutdown", "Log slow queries", "Cache lookups", "Fix off-by-one in export", "Add feature flag", "Remove feature flag", "Upgrade to Python 3.11",
	"Bump express", "Add rate limiting", "Return 404 for unknown ids", "Fix timezone in report", "Make tests pass", "more logging", "temp fix", "debug", "Small fixes",
	"Add healthcheck to compose", "Split service into modules", "Retry failed webhook deliveries", "Validate input on upload", "Add CSV header", "Sort export by date"}

// mazeCommitMsgs are what a repository's developer writes, with the company's own words and ticket keys.
func (w *World) mazeCommitMsgs(f fake) []string {
	msgs := append(sample(w, commitMsgs, len(commitMsgs)/2, "commit msgs"), w.MazeVocab.Commits...)
	if keys := w.MazeVocab.Tickets; len(keys) > 0 {
		form := w.newFake("ticket form").pick([]string{"%[1]s-%[2]d: %[3]s", "[%[1]s-%[2]d] %[3]s", "%[1]s-%[2]d %[3]s", "%[3]s (%[1]s-%[2]d)"})
		for i := range msgs {
			if f.r.Intn(3) == 0 && !strings.HasPrefix(msgs[i], "Merge") {
				msgs[i] = fmt.Sprintf(form, f.pick(keys), 40+f.r.Intn(3000), msgs[i])
			}
		}
	}
	return msgs
}

// gitHex is an object id.
func gitHex(f fake) string {
	return fmt.Sprintf("%016x%016x%08x", f.r.Uint64(), f.r.Uint64(), f.r.Uint32())
}

// gitZone is a UK developer's offset at t: summer time April to October.
func gitZone(t int64) string {
	if m := time.Unix(t, 0).UTC().Month(); m >= time.April && m <= time.October {
		return "+0100"
	}
	return "+0000"
}

// fetchNote is url as git fetch writes it in FETCH_HEAD: without its user (and password), its
// trailing / or .git.
func fetchNote(url string) string {
	if i := strings.Index(url, "://"); i >= 0 {
		if j := strings.LastIndex(url, "@"); j > i {
			url = url[:i+3] + url[j+1:]
		}
	} else if i := strings.Index(url, "@"); i >= 0 && i < strings.Index(url, ":") {
		url = url[i+1:]
	}
	return strings.TrimSuffix(strings.TrimRight(url, "/"), ".git")
}

// reflog is a working copy's history as its reflogs keep it: HEAD's, the branch's and origin's.
type reflog struct {
	head, branch, origin strings.Builder
	sha, fetched, orig   string
	remote               string // where origin's branch is
	topics               []string
	pulls                int
}

func (r *reflog) add(who string, ts int64, old, new, msg string, branch bool) {
	l := fmt.Sprintf("%s %s %s %d %s\t%s\n", old, new, who, ts, gitZone(ts), msg)
	r.head.WriteString(l)
	if branch {
		r.branch.WriteString(l)
	}
	r.sha = new
}

// mazeReflog is n operations of a developer on branch since a clone of url at ts.
func (w *World) mazeReflog(f fake, who, url, branch string, ts int64, n int) *reflog {
	r, zero := &reflog{}, strings.Repeat("0", 40)
	r.add(who, ts, zero, gitHex(f), "clone: from "+url, true)
	r.fetched, r.remote = r.sha, r.sha
	fmt.Fprintf(&r.origin, "%s %s %s %d %s\tclone: from %s\n", zero, r.sha, who, ts, gitZone(ts), url)
	msgs := w.mazeCommitMsgs(f)
	now := time.Now().UTC().Unix()
	last := ""
	for i := 0; i < n; i++ {
		ts += int64(1800 + f.r.Intn(int(max(7200, (now-86400*2-ts)/int64(n-i)))))
		switch x := f.r.Intn(20); {
		case x < 8:
			last = msgs[f.r.Intn(len(msgs))]
			op := "commit"
			if strings.HasPrefix(last, "Merge") {
				op = "commit (merge)"
			}
			r.orig = r.sha
			r.add(who, ts, r.sha, gitHex(f), op+": "+last, true)
		case x < 13: // a pull: origin moves on, and so does the branch
			old := r.sha
			r.fetched, r.pulls = gitHex(f), r.pulls+1
			fmt.Fprintf(&r.origin, "%s %s %s %d %s\tpull: fast-forward\n", r.remote, r.fetched, who, ts, gitZone(ts))
			r.remote = r.fetched
			r.orig = old
			if f.r.Intn(4) == 0 {
				r.add(who, ts, old, gitHex(f), "pull: Merge made by the 'ort' strategy.", true)
			} else {
				r.add(who, ts, old, r.fetched, "pull: Fast-forward", true)
			}
		case x < 14 && last != "":
			r.add(who, ts, r.sha, gitHex(f), "commit (amend): "+last, true)
		case x < 17: // a topic branch, merged back or left
			slug := strings.Trim(strings.Map(func(c rune) rune {
				if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
					return c
				}
				return '-'
			}, strings.ToLower(msgs[f.r.Intn(len(msgs))])), "-")
			for strings.Contains(slug, "--") {
				slug = strings.ReplaceAll(slug, "--", "-")
			}
			if len(slug) > 28 { // cut at a word
				if i := strings.LastIndex(slug[:28], "-"); i > 8 {
					slug = slug[:i]
				} else {
					slug = slug[:28]
				}
			}
			topic := f.pick([]string{"feature/", "fix/", "hotfix/", "chore/", ""}) + slug
			base := r.sha
			r.add(who, ts, base, base, "checkout: moving from "+branch+" to "+topic, false)
			for range 1 + f.r.Intn(3) {
				ts += int64(600 + f.r.Intn(5400))
				last = msgs[f.r.Intn(len(msgs))]
				r.add(who, ts, r.sha, gitHex(f), "commit: "+last, false)
			}
			tip := r.sha
			ts += int64(300 + f.r.Intn(3600))
			r.add(who, ts, tip, base, "checkout: moving from "+topic+" to "+branch, false)
			if f.r.Intn(3) > 0 {
				r.orig = base
				r.add(who, ts+int64(20+f.r.Intn(200)), base, tip, "merge "+topic+": Fast-forward", true)
			} else {
				r.topics = append(r.topics, topic+" "+tip)
			}
		case x < 18 && r.orig != "":
			r.add(who, ts, r.sha, r.orig, "reset: moving to HEAD~1", true)
		default:
			r.fetched, r.pulls = gitHex(f), r.pulls+1
			fmt.Fprintf(&r.origin, "%s %s %s %d %s\tpull --rebase: fast-forward\n", r.remote, r.fetched, who, ts, gitZone(ts))
			r.remote = r.fetched
			r.orig = r.sha
			r.add(who, ts, r.sha, r.fetched, "pull --rebase (start): checkout "+r.fetched, false)
			r.add(who, ts, r.sha, r.sha, "pull --rebase (finish): returning to refs/heads/"+branch, false)
			fmt.Fprintf(&r.branch, "%s %s %s %d %s\tpull --rebase (finish): refs/heads/%s onto %s\n", r.orig, r.sha, who, ts, gitZone(ts), branch, r.fetched)
		}
	}
	return r
}

// mazeRepos are working copies of a host's source repositories under root, with their git
// metadata. Each repo's config holds a secret issued per session (realm maze), useless anywhere. Its
// remote is one of the maze's git servers and its database one of its database hosts, so both resolve.
// h, if not nil, takes the sizes of the clone's packs and index and the hooks' modes.
func (w *World) mazeRepos(host, org, root string, repos []string, win bool, h *shell.Host) map[string]string {
	f := w.newFake(host, "src")
	sep, nl := "/", "\n"
	if win {
		sep, nl = `\`, "\r\n"
	}
	if len(repos) == 0 {
		repos = []string{"api", "web-portal", "worker", "infra"}
	}
	dns := strings.ToLower(w.AD.DNS)
	server := func(want func(*mazeKind) bool, fallback string) string { // a generated host of that kind, by name
		var ks []*mazeKind
		for _, k := range w.maze.kinds {
			if k.lin != nil && want(k) {
				ks = append(ks, k)
			}
		}
		if len(ks) == 0 {
			return fallback
		}
		return w.mazeNamed(ks[f.r.Intn(len(ks))].prefix, 2+f.r.Intn(38))
	}
	owner := "root"
	if h != nil {
		for _, u := range h.Users {
			if strings.HasPrefix(root, u.Home+"/") && u.Home != "/" {
				owner = u.Name
			}
		}
	}
	git := server(func(k *mazeKind) bool { return slices.Contains(k.data, "source") }, "git")
	remote := f.pick([]string{"http://%[1]s:3000/%[2]s/%[3]s.git", "http://%[1]s.%[4]s:3000/%[2]s/%[3]s.git", "git@%[1]s:%[2]s/%[3]s.git", "ssh://git@%[1]s.%[4]s/%[2]s/%[3]s.git"})
	branch := f.pick([]string{"main", "main", "master", "develop"})
	who := w.gitIdent(f)
	out := map[string]string{}
	n := 2 + f.r.Intn(2)
	for _, i := range f.r.Perm(len(repos))[:min(n, len(repos))] {
		repo := repos[i]
		dir := root + sep + repo
		put := func(p, d string) {
			out[dir+sep+strings.ReplaceAll(p, "/", sep)] = strings.ReplaceAll(d, "\n", nl)
		}
		raw := func(p, d, mode string) { // as git writes it, on any system
			out[dir+sep+strings.ReplaceAll(p, "/", sep)] = d
			if h != nil && mode != "0644" {
				h.Meta[dir+"/"+p] = mode + " " + owner + " " + owner
			}
		}
		url := fmt.Sprintf(remote, git, org, repo, dns)
		secret := "${issued:maze:" + repo + "@" + strings.ToLower(host) + "}"
		db, dbHost := strings.ReplaceAll(repo, "-", "_"), server(func(k *mazeKind) bool { return k.db }, repo+"-db")+"."+dns
		w.mazeGitDir(f, raw, h, dir, owner, who, url, branch, win)
		put("README.md", fmt.Sprintf(f.pick([]string{
			"# %[1]s\n\nInternal service. Owned by the %[4]s team.\n\n## Running locally\n\n    make run\n\nProduction config lives in the vault; see `deploy/` for the pipeline.\n",
			"# %[1]s\n\nSee Confluence for the design doc.\n\nBuild: `make build`. Deploys go through CI, don't push to %[2]s directly.\n",
			"%[1]s\n%[3]s\n\nOwner: %[4]s\nOn-call: see PagerDuty schedule \"%[5]s\"\n\nLocal dev needs a copy of the prod config, ask in %[6]s.\n",
			"# %[1]s\n\nTODO: write a README\n",
			"# %[1]s\n\n## Config\n\nEverything comes from the environment; the pipeline sets it. Never commit real credentials.\n\n## Release\n\nTag `vX.Y.Z` on %[2]s, CI does the rest.\n",
			"## %[1]s\n\nQuestions: %[6]s\n\n```\nmake test\nmake build\n```\n\nRelease notes are in CHANGELOG.md (when someone remembers).\n",
			"%[1]s - %[4]s\n\nsetup:\n  cp .env.example .env   # and fill it in\n  make run\n"}),
			repo, branch, strings.Repeat("=", len(repo)), vocab(f, w.MazeVocab.Teams, "platform"), vocab(f, w.MazeVocab.Oncall, "platform"), vocab(f, w.MazeVocab.Channels, "#platform")))
		env := pickOf(f, [][4]string{{"DB_HOST", "DB_NAME", "DB_USER", "DB_PASSWORD"}, {"DATABASE_HOST", "DATABASE_NAME", "DATABASE_USER", "DATABASE_PASSWORD"},
			{"PGHOST", "PGDATABASE", "PGUSER", "PGPASSWORD"}, {"POSTGRES_HOST", "POSTGRES_DB", "POSTGRES_USER", "POSTGRES_PASSWORD"}, {"APP_DB_HOST", "APP_DB_NAME", "APP_DB_USER", "APP_DB_PASS"}})
		role := db + f.pick([]string{"_app", "_app", "_svc", "_rw", "", "_user"})
		lang := pickOf(f, []int{0, 2, 3})
		switch f.r.Intn(4) { // where the planted secret is
		case 0:
			ph := f.pick([]string{"changeme", "CHANGEME", "", "<set me>", "xxx", "secret", "replace-me", "TODO"})
			put(".env.example", fmt.Sprintf("%s=localhost\n%s=%s\n%s=%s\n%s=%s\n", env[0], env[1], db, env[2], role, env[3], ph)+f.pick([]string{"", "PORT=8080\n", "LOG_LEVEL=debug\n"}))
			put(".env", fmt.Sprintf("%s%s=%s\n%s=%s\n%s=%s\n%s=%s\n", f.pick([]string{"# do not commit\n", "", "# prod - temporary\n", "# copied from the box, " + time.Now().AddDate(0, -1-f.r.Intn(9), 0).Format("Jan 2006") + "\n"}),
				env[0], dbHost, env[1], db, env[2], role, env[3], secret)+f.pick([]string{"", "PORT=8080\n", "LOG_LEVEL=info\n", "APP_ENV=production\n"}))
		case 1:
			put("config/database.yml", fmt.Sprintf(f.pick([]string{
				"default: &default\n  adapter: postgresql\n  pool: 5\n\ndevelopment:\n  <<: *default\n  database: %[1]s_dev\n\nproduction:\n  <<: *default\n  host: %[2]s\n  database: %[1]s\n  username: %[4]s\n  password: \"%[3]s\"\n",
				"default: &default\n  adapter: postgresql\n  encoding: unicode\n  pool: <%%= ENV.fetch(\"RAILS_MAX_THREADS\") { 5 } %%>\n\ndevelopment:\n  <<: *default\n  database: %[1]s_development\n\ntest:\n  <<: *default\n  database: %[1]s_test\n\nproduction:\n  <<: *default\n  host: %[2]s\n  database: %[1]s\n  username: %[4]s\n  password: '%[3]s'\n"}),
				db, dbHost, secret, role))
			lang = 4 // Rails reads config/database.yml
		case 2:
			extra := ""
			for _, l := range f.r.Perm(5)[:1+f.r.Intn(3)] {
				extra += []string{"LOG_LEVEL=" + f.pick([]string{"warn", "info", "error"}) + "\n", "APP_ENV=production\n", "PORT=" + f.pick([]string{"8080", "3000", "5000"}) + "\n",
					"WORKERS=" + strconv.Itoa(2+f.r.Intn(6)) + "\n", "TZ=Europe/London\n"}[l]
			}
			put(f.pick([]string{"deploy/prod.env", "deploy/production.env", "config/prod.env", "env/prod.env"}), fmt.Sprintf("%s=%s\n%s=%s\n%s=%s\n%s=%s\n", env[0], dbHost, env[1], db, env[2], role, env[3], secret)+extra)
		default:
			lang = 1 // .NET: the connection string in appsettings
		}
		w.mazeService(f, put, lang, repo, env, dbHost, db, role, secret)
		bin := map[int]string{0: "go build -o bin/" + repo + " ./cmd/" + repo, 1: "dotnet publish src -c Release -o out", 2: "python3 -m compileall -q .", 4: "bundle install --deployment"}[lang]
		test := map[int]string{0: "go test ./...", 1: "dotnet test", 2: "python3 -m pytest -q", 4: "bundle exec rspec"}[lang]
		if bin == "" {
			bin, test = "npm ci && npm run build --if-present", "npm test"
		}
		deploy := f.pick([]string{"deploy.sh", "deploy/release.sh", "scripts/deploy.sh", "bin/deploy", "ci/deploy.sh"})
		put("Makefile", fmt.Sprintf(f.pick([]string{
			".PHONY: build test run\n\nbuild:\n\t%[1]s\n\ntest:\n\t%[2]s\n\nrun: build\n\t%[3]s\n",
			"SERVICE ?= %[4]s\nVERSION ?= $(shell git describe --tags --always --dirty)\n\n.PHONY: all build test lint clean docker\n\nall: test build\n\nbuild:\n\t%[1]s\n\ntest:\n\t%[2]s\n\ndocker:\n\tdocker build -t $(REGISTRY)/$(SERVICE):$(VERSION) .\n\nclean:\n\trm -rf bin out dist\n",
			"# %[4]s - common tasks\nSHELL := /bin/bash\n\ndefault: build\n\nbuild: ## build the service\n\t%[1]s\n\ntest: ## run the tests\n\t%[2]s\n\ndeploy: build ## ship it (needs DEPLOY_HOST)\n\t./%[5]s %[4]s $(ENV)\n\nhelp:\n\t@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = \":.*?## \"}; {printf \"%%-12s %%s\\n\", $$1, $$2}'\n\n.PHONY: default build test deploy help\n",
			"build:\n\t%[1]s\ntest:\n\t%[2]s\n.PHONY: build test\n"}),
			bin, test, map[bool]string{true: "./bin/" + repo, false: "./" + deploy + " local"}[lang == 0], repo, deploy))
		put(deploy, w.mazeDeployScript(f, repo, org, deploy))
		ci := fmt.Sprintf("./%s %s", deploy, repo)
		switch f.r.Intn(5) {
		case 0:
			put("deploy/pipeline.yml", fmt.Sprintf("stages: [build, test, deploy]\n\nbuild:\n  stage: build\n  script:\n    - make build\n\ndeploy-prod:\n  stage: deploy\n  when: manual\n  script:\n    - %s prod\n", ci))
		case 1:
			put(".gitlab-ci.yml", fmt.Sprintf(f.pick([]string{"stages:\n  - test\n  - deploy\n\ntest:\n  stage: test\n  script: make test\n\ndeploy:\n  stage: deploy\n  only: [%[1]s]\n  script: %[2]s\n",
				"stages: [test, build, deploy]\n\nvariables:\n  GIT_DEPTH: \"10\"\n\nunit:\n  stage: test\n  script:\n    - make test\n\nbuild:\n  stage: build\n  script:\n    - make build\n\nproduction:\n  stage: deploy\n  rules:\n    - if: $CI_COMMIT_BRANCH == \"%[1]s\"\n      when: manual\n  script:\n    - %[2]s prod\n"}), branch, ci))
		case 2:
			put("Jenkinsfile", fmt.Sprintf(f.pick([]string{"pipeline {\n  agent any\n  stages {\n    stage('Build') { steps { sh 'make build' } }\n    stage('Deploy') {\n      when { branch '%[1]s' }\n      steps { sh '%[2]s' }\n    }\n  }\n}\n",
				"pipeline {\n    agent { label 'linux' }\n    options { timestamps() }\n    stages {\n        stage('Test') {\n            steps {\n                sh 'make test'\n            }\n        }\n        stage('Deploy') {\n            when { branch '%[1]s' }\n            steps {\n                sh '%[2]s prod'\n            }\n        }\n    }\n}\n"}), branch, ci))
		case 3:
			put(".github/workflows/deploy.yml", fmt.Sprintf("name: deploy\non:\n  push:\n    branches: [%s]\njobs:\n  deploy:\n    runs-on: self-hosted\n    steps:\n      - uses: actions/checkout@v4\n      - run: make build && %s\n", branch, ci))
		default:
			put("azure-pipelines.yml", fmt.Sprintf("trigger:\n  - %s\n\npool:\n  name: Default\n\nsteps:\n  - script: make build\n  - script: %s\n    displayName: Deploy\n", branch, ci))
		}
	}
	return out
}

// mazeGitDir is a working copy's .git: what the clone made, the pack it fetched and the reflogs of
// its owner's work since.
func (w *World) mazeGitDir(f fake, raw func(p, d, mode string), h *shell.Host, dir, owner, who, url, branch string, win bool) {
	now := time.Now().UTC().Unix()
	r := w.mazeReflog(f, who, url, branch, now-int64(30+f.r.Intn(300))*86400, 6+f.r.Intn(14))
	gitSkeleton(func(p, d, mode string) { raw(strings.TrimPrefix(p, "/"), d, mode) }, ".git")
	raw(".git/HEAD", "ref: refs/heads/"+branch+"\n", "0644")
	cfg := fmt.Sprintf("[core]\n\trepositoryformatversion = 0\n\tfilemode = %t\n\tbare = false\n\tlogallrefupdates = true\n", !win)
	if win {
		cfg += "\tsymlinks = false\n\tignorecase = true\n"
	}
	cfg += fmt.Sprintf("[remote \"origin\"]\n\turl = %s\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"%s\"]\n\tremote = origin\n\tmerge = refs/heads/%s\n", url, branch, branch)
	cfg += f.pick([]string{"", "", "[pull]\n\trebase = false\n", "[pull]\n\trebase = true\n"})
	raw(".git/config", cfg, "0644")
	packed := "# pack-refs with: peeled fully-peeled sorted \n"
	refs := []string{}
	for _, b := range f.r.Perm(4)[:f.r.Intn(4)] {
		refs = append(refs, gitHex(f)+" refs/remotes/origin/"+[]string{"develop", "release/" + strconv.Itoa(1+f.r.Intn(4)) + "." + strconv.Itoa(f.r.Intn(20)), "hotfix/cutover", "feature/exports"}[b])
	}
	refs = append(refs, strings.Fields(r.head.String())[1]+" refs/remotes/origin/"+branch)
	slices.SortFunc(refs, func(a, b string) int { return strings.Compare(a[41:], b[41:]) })
	packed += strings.Join(refs, "\n") + "\n"
	for range f.r.Intn(4) {
		packed += gitHex(f) + " refs/tags/v" + strconv.Itoa(f.r.Intn(3)) + "." + strconv.Itoa(f.r.Intn(30)) + "." + strconv.Itoa(f.r.Intn(10)) + "\n^" + gitHex(f) + "\n"
	}
	raw(".git/packed-refs", packed, "0644")
	raw(".git/refs/heads/"+branch, r.sha+"\n", "0644")
	for _, t := range r.topics {
		name, sha, _ := strings.Cut(t, " ")
		raw(".git/refs/heads/"+name, sha+"\n", "0644")
	}
	raw(".git/refs/remotes/origin/HEAD", "ref: refs/remotes/origin/"+branch+"\n", "0644")
	clone := strings.SplitN(r.head.String(), "\n", 2)[0] + "\n"
	raw(".git/logs/HEAD", r.head.String(), "0644")
	raw(".git/logs/refs/heads/"+branch, r.branch.String(), "0644")
	raw(".git/logs/refs/remotes/origin/HEAD", clone, "0644")
	if r.pulls > 0 {
		raw(".git/refs/remotes/origin/"+branch, r.fetched+"\n", "0644")
		raw(".git/logs/refs/remotes/origin/"+branch, r.origin.String(), "0644")
		raw(".git/FETCH_HEAD", r.fetched+"\t\tbranch '"+branch+"' of "+fetchNote(url)+"\n", "0644")
	}
	if r.orig != "" {
		raw(".git/ORIG_HEAD", r.orig+"\n", "0644")
	}
	if h != nil { // the pack the clone fetched, as big as the history it holds, and the index
		hist := 40 + f.r.Intn(2500)
		pack := dir + "/.git/objects/pack/pack-" + gitHex(f)
		h.Sizes[pack+".pack"], h.Sizes[pack+".idx"] = int64(30000+hist*(1500+f.r.Intn(4000))), int64(1072+hist*4*28+40)
		h.Meta[pack+".pack"], h.Meta[pack+".idx"] = "0444 "+owner+" "+owner, "0444 "+owner+" "+owner
		h.Sizes[dir+"/.git/index"] = int64(12 + (30+f.r.Intn(500))*(62+20+f.r.Intn(30)) + 20)
		h.Dirs = append(h.Dirs, dir+"/.git/objects/info", dir+"/.git/refs/tags", dir+"/.git/branches")
	}
}

// mazeService is a repository's code: a small service of one kind (0 Go, 1 .NET, 2 Python, 3 Node,
// 4 Rails) written one of a few ways, reading its database settings from env.
func (w *World) mazeService(f fake, put func(p, d string), lang int, repo string, env [4]string, dbHost, db, role, secret string) {
	switch lang {
	case 0:
		gover := f.pick([]string{"1.21", "1.22", "1.23"})
		switch f.r.Intn(3) {
		case 0:
			put("go.mod", "module "+strings.ToLower(w.AD.NetBIOS)+".internal/"+repo+"\n\ngo "+gover+"\n")
			put("cmd/"+repo+"/main.go", "package main\n\nimport (\n\t\"log\"\n\t\"net/http\"\n\t\"os\"\n)\n\nfunc main() {\n\tdsn := os.Getenv(\""+env[0]+"\")\n\tlog.Printf(\"starting, db %s\", dsn)\n\thttp.HandleFunc(\"/healthz\", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(\"ok\")) })\n\tlog.Fatal(http.ListenAndServe(\":8080\", nil))\n}\n")
		case 1:
			put("go.mod", "module "+strings.ToLower(w.AD.NetBIOS)+".internal/"+repo+"\n\ngo "+gover+"\n\nrequire github.com/lib/pq v1.10.9\n")
			put("cmd/"+repo+"/main.go", fmt.Sprintf("package main\n\nimport (\n\t\"database/sql\"\n\t\"fmt\"\n\t\"log\"\n\t\"net/http\"\n\t\"os\"\n\n\t_ \"github.com/lib/pq\"\n)\n\nfunc main() {\n"+
				"\tdsn := fmt.Sprintf(\"host=%%s dbname=%%s user=%%s password=%%s sslmode=disable\", os.Getenv(\"%s\"), os.Getenv(\"%s\"), os.Getenv(\"%s\"), os.Getenv(\"%s\"))\n"+
				"\tdb, err := sql.Open(\"postgres\", dsn)\n\tif err != nil {\n\t\tlog.Fatal(err)\n\t}\n\tdefer db.Close()\n\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(\"/health\", func(w http.ResponseWriter, r *http.Request) {\n"+
				"\t\tif err := db.PingContext(r.Context()); err != nil {\n\t\t\thttp.Error(w, \"db down\", http.StatusServiceUnavailable)\n\t\t\treturn\n\t\t}\n\t\tw.WriteHeader(http.StatusOK)\n\t})\n"+
				"\taddr := \":\" + envOr(\"PORT\", \"8080\")\n\tlog.Printf(\"%s listening on %%s\", addr)\n\tlog.Fatal(http.ListenAndServe(addr, mux))\n}\n\n"+
				"func envOr(k, def string) string {\n\tif v := os.Getenv(k); v != \"\" {\n\t\treturn v\n\t}\n\treturn def\n}\n", env[0], env[1], env[2], env[3], repo))
		default:
			put("go.mod", "module "+strings.ToLower(w.AD.NetBIOS)+".internal/"+repo+"\n\ngo "+gover+"\n\nrequire github.com/go-chi/chi/v5 v5.0.12\n")
			put("main.go", "package main\n\nimport (\n\t\"log/slog\"\n\t\"net/http\"\n\t\"os\"\n\n\t\"github.com/go-chi/chi/v5\"\n\t\"github.com/go-chi/chi/v5/middleware\"\n)\n\nfunc main() {\n"+
				"\tlogger := slog.New(slog.NewJSONHandler(os.Stdout, nil))\n\tr := chi.NewRouter()\n\tr.Use(middleware.RequestID, middleware.Recoverer)\n"+
				"\tr.Get(\"/healthz\", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(\"ok\")) })\n\tlogger.Info(\"starting\", \"service\", \""+repo+"\", \"db\", os.Getenv(\""+env[0]+"\"))\n"+
				"\tif err := http.ListenAndServe(\":8080\", r); err != nil {\n\t\tlogger.Error(\"server stopped\", \"err\", err)\n\t\tos.Exit(1)\n\t}\n}\n")
		}
	case 1:
		put(f.pick([]string{"src/appsettings.json", "src/appsettings.Production.json"}), fmt.Sprintf(f.pick([]string{
			"{\n  \"ConnectionStrings\": {\n    \"Main\": \"Host=%[1]s;Database=%[2]s;Username=%[3]s;Password=%[4]s\"\n  },\n  \"Logging\": { \"LogLevel\": { \"Default\": \"Information\" } }\n}\n",
			"{\n  \"Logging\": {\n    \"LogLevel\": {\n      \"Default\": \"Warning\",\n      \"Microsoft.AspNetCore\": \"Warning\"\n    }\n  },\n  \"AllowedHosts\": \"*\",\n  \"ConnectionStrings\": {\n    \"DefaultConnection\": \"Server=%[1]s;Port=5432;Database=%[2]s;User Id=%[3]s;Password=%[4]s;\"\n  }\n}\n"}),
			dbHost, db, role, secret))
		put("src/Program.cs", f.pick([]string{"var builder = WebApplication.CreateBuilder(args);\nvar app = builder.Build();\napp.MapGet(\"/healthz\", () => \"ok\");\napp.Run();\n",
			"var builder = WebApplication.CreateBuilder(args);\nbuilder.Services.AddHealthChecks();\nbuilder.Services.AddControllers();\n\nvar app = builder.Build();\napp.MapHealthChecks(\"/health\");\napp.MapControllers();\napp.Run();\n"}))
	case 2:
		switch f.r.Intn(3) {
		case 0:
			put("requirements.txt", "fastapi==0.110.0\nuvicorn==0.29.0\nasyncpg==0.29.0\n")
			put("app.py", "import os\n\nimport asyncpg\nfrom fastapi import FastAPI\n\napp = FastAPI()\n\n\n@app.get('/healthz')\nasync def health():\n    return {'status': 'ok'}\n")
		case 1:
			put("requirements.txt", f.pick([]string{"flask==3.0.3\npsycopg2-binary==2.9.9\nrequests==2.32.3\n", "flask==2.3.3\npsycopg2-binary==2.9.7\nrequests==2.31.0\ngunicorn==21.2.0\n"}))
			put("app.py", "import os\nfrom flask import Flask\n\napp = Flask(__name__)\n\n@app.get('/healthz')\ndef health():\n    return 'ok'\n\nif __name__ == '__main__':\n    app.run(port=int(os.environ.get('PORT', 8080)))\n")
		default:
			put("requirements.txt", "Flask>=2.2,<3\npsycopg2-binary\ngunicorn\n")
			put(strings.ReplaceAll(repo, "-", "_")+"/__init__.py", fmt.Sprintf("import os\n\nimport psycopg2\nfrom flask import Flask, jsonify\n\n\ndef get_conn():\n    return psycopg2.connect(\n        host=os.environ['%s'],\n        dbname=os.environ['%s'],\n"+
				"        user=os.environ['%s'],\n        password=os.environ['%s'],\n        connect_timeout=5,\n    )\n\n\ndef create_app():\n    app = Flask(__name__)\n\n    @app.route('/health')\n    def health():\n"+
				"        with get_conn() as conn, conn.cursor() as cur:\n            cur.execute('select 1')\n        return jsonify(status='ok')\n\n    return app\n", env[0], env[1], env[2], env[3]))
			put("wsgi.py", "from "+strings.ReplaceAll(repo, "-", "_")+" import create_app\n\napp = create_app()\n")
		}
	case 4:
		put("Gemfile", "source 'https://rubygems.org'\n\nruby '"+f.pick([]string{"3.2.2", "3.2.4", "3.3.0"})+"'\n\ngem 'rails', '~> "+f.pick([]string{"7.0.8", "7.1.3"})+"'\ngem 'pg', '~> 1.5'\ngem 'puma', '~> 6.4'\n")
		put("config.ru", "require_relative \"config/environment\"\n\nrun Rails.application\nRails.application.load_server\n")
	default:
		put("package.json", fmt.Sprintf("{\n  \"name\": \"%s\",\n  \"version\": \"%d.%d.%d\",\n  \"private\": true,\n  \"main\": \"index.js\",\n  \"scripts\": { \"start\": \"node index.js\", \"test\": \"%s\" },\n  \"dependencies\": { \"express\": \"^4.%d.%d\", \"pg\": \"^8.%d.%d\" }\n}\n",
			repo, 1+f.r.Intn(3), f.r.Intn(20), f.r.Intn(10), f.pick([]string{"jest", "mocha", "echo \\\"no tests\\\""}), 17+f.r.Intn(3), f.r.Intn(4), 10+f.r.Intn(3), f.r.Intn(6)))
		put("index.js", f.pick([]string{"const express = require('express');\nconst app = express();\napp.get('/healthz', (req, res) => res.send('ok'));\napp.listen(process.env.PORT || 8080);\n",
			fmt.Sprintf("'use strict';\n\nconst express = require('express');\nconst { Pool } = require('pg');\n\nconst pool = new Pool({\n  host: process.env.%s,\n  database: process.env.%s,\n  user: process.env.%s,\n  password: process.env.%s,\n});\nconst app = express();\napp.use(express.json());\n\n"+
				"app.get('/health', async (req, res) => {\n  try {\n    await pool.query('SELECT 1');\n    res.json({ status: 'ok' });\n  } catch (err) {\n    res.status(503).json({ status: 'db unavailable' });\n  }\n});\n\n"+
				"const port = process.env.PORT || 3000;\napp.listen(port, () => console.log(`%s listening on ${port}`));\n", env[0], env[1], env[2], env[3], repo)}))
	}
}

// mazeDeployScript is how a repository ships: rsync, a tarball over scp, Ansible, a registry and kubectl, or docker over ssh.
func (w *World) mazeDeployScript(f fake, repo, org, name string) string {
	dom := strings.ToLower(w.Domain)
	switch f.r.Intn(5) {
	case 0:
		return "#!/bin/bash\nset -euo pipefail\n# usage: " + name + " <service> [env]\nSVC=${1:?service}\nENV=${2:-prod}\n: \"${DEPLOY_HOST:?set by the pipeline for $ENV}\"\n\nmake build\nrsync " +
			f.pick([]string{"-az --delete", "-avz --delete --exclude .git", "-rlptz --delete-after"}) + " ./ \"deploy@$DEPLOY_HOST:/srv/$SVC/\"\nssh \"deploy@$DEPLOY_HOST\" \"sudo systemctl restart $SVC\"\n"
	case 1:
		return "#!/usr/bin/env bash\n# Build a tarball and ship it. Called from CI: TARGET is set per environment.\nset -eu\nname=" + repo + "\nver=$(git rev-parse --short HEAD)\ntgz=/tmp/$name-$ver.tar.gz\n\n" +
			"tar czf \"$tgz\" --exclude=.git .\nscp -q \"$tgz\" \"${DEPLOY_USER:-deploy}@${TARGET}:/tmp/\"\n" +
			"ssh \"${DEPLOY_USER:-deploy}@${TARGET}\" \"mkdir -p /opt/$name/releases/$ver && tar xzf /tmp/$name-$ver.tar.gz -C /opt/$name/releases/$ver && ln -sfn /opt/$name/releases/$ver /opt/$name/current && sudo systemctl restart $name\"\nrm -f \"$tgz\"\n"
	case 2:
		return "#!/bin/sh\n# deploy through the ops playbook; the inventory lives in the infra repo\nset -e\nENVIRONMENT=\"${1:-production}\"\n[ $# -gt 0 ] && shift\n\n" +
			"ansible-playbook -i \"../infra/inventories/$ENVIRONMENT\" playbooks/deploy.yml \\\n  -e \"app=" + repo + " version=${CI_COMMIT_SHA:-$(git rev-parse HEAD)}\" \"$@\"\n"
	case 3:
		return "#!/bin/bash\nset -euo pipefail\n\nREGISTRY=${REGISTRY:-registry." + dom + "}\nIMAGE=\"$REGISTRY/" + org + "/" + repo + ":${TAG:-$(git rev-parse --short HEAD)}\"\n\n" +
			"docker build -t \"$IMAGE\" .\ndocker push \"$IMAGE\"\nkubectl -n \"${NAMESPACE:-" + org + "}\" set image deployment/" + repo + " " + repo + "=\"$IMAGE\"\n" +
			"kubectl -n \"${NAMESPACE:-" + org + "}\" rollout status deployment/" + repo + " --timeout=180s\n"
	}
	return "#!/usr/bin/env bash\nset -e\nhost=${DEPLOY_HOST:?}\n\ndocker build -t " + org + "/" + repo + ":latest .\ndocker save " + org + "/" + repo + ":latest | gzip | ssh deploy@$host 'gunzip | docker load'\n" +
		"ssh deploy@$host 'cd /srv/" + repo + " && docker compose up -d'\n"
}
