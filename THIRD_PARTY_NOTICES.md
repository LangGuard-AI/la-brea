# Third-party notices

La Brea's own code and data are licensed under the Server Side Public License, version 1 (`LICENSE`).
To match real systems, some plug-ins and emulators carry files copied from upstream software, and the
binary is built with Go and three Go modules. Those parts stay under their own licences, listed below.
The texts are in `LICENSES/`. They ship in the repository, the container image (`/app`) and the
release package (and so in `/opt/labrea` once installed).

## Built into the binary

| Component | Licence | Text |
| --- | --- | --- |
| Go standard library and runtime | BSD-3-Clause | `LICENSES/BSD-3-Clause-Go.txt` |
| golang.org/x/crypto v0.62.0 | BSD-3-Clause | `LICENSES/BSD-3-Clause-golang.org-x-crypto.txt` |
| golang.org/x/sys v0.51.0 | BSD-3-Clause | `LICENSES/BSD-3-Clause-golang.org-x-sys.txt` |
| gopkg.in/yaml.v3 v3.0.1 | MIT and Apache-2.0 | `LICENSES/yaml.v3-LICENSE.txt`, `LICENSES/yaml.v3-NOTICE.txt`, `LICENSES/Apache-2.0.txt` |

## Files copied from upstream software

| Where in La Brea | Copied from | Licence | Text |
| --- | --- | --- | --- |
| `plugins/drupal-newsroom/tree/web/` (`index.php`, `update.php`, `core/` and the other files the plug-in lists as verbatim); Drupal core's JavaScript in `plugins/drupal-newsroom/recordings/` (`drupal.js`, `drupalSettingsLoader.js`, `ajax.js`, `tabledrag.js`) | Drupal 11 core | GPL-2.0-or-later | `LICENSES/GPL-2.0.txt`, `LICENSES/Drupal-COPYRIGHT.txt` |
| `jquery.min.js` in `plugins/drupal-newsroom/recordings/` | jQuery 4.0.0 | MIT | `LICENSES/MIT-jQuery.txt` |
| `plugins/drupal-newsroom/tree/vendor/bin/drush` | Drush 13 | GPL-2.0-or-later | `LICENSES/GPL-2.0.txt` |
| `plugins/drupal-newsroom/tree/etc-nginx/` | Ubuntu 22.04's nginx 1.18.0 packages (nginx's own files and Debian's packaging files) | BSD-2-Clause, and the terms in the package's copyright file | `LICENSES/BSD-2-Clause-nginx.txt`, `LICENSES/ubuntu/nginx.copyright` |
| `plugins/monitoring/plugin.yaml`: Grafana's `README.md`, `NOTICE.md`, `conf/defaults.ini`, `conf/sample.ini`, `conf/ldap.toml`, its packaged start scripts and default files | Grafana 9.5.21 | AGPL-3.0-only | `LICENSES/AGPL-3.0.txt` |
| `plugins/monitoring/plugin.yaml`: Prometheus's default files, configs and console READMEs | Ubuntu 22.04's prometheus, prometheus-node-exporter and prometheus-blackbox-exporter packages | Apache-2.0 | `LICENSES/Apache-2.0.txt`, `LICENSES/Prometheus-NOTICE.txt`, `LICENSES/ubuntu/prometheus.copyright` |
| `plugins/vite-dev-server/project/node_modules/vite/`; Vite's client and `vite.svg` in `plugins/vite-dev-server/recordings/` | Vite 7.3.7 | MIT | `LICENSES/MIT-Vite.txt` |
| `plugins/vite-dev-server/project/node_modules/react/`; React, React DOM and React Refresh in `plugins/vite-dev-server/recordings/` | React 19.3.1 | MIT | `LICENSES/MIT-React.txt` |
| `internal/shell/skel/bashrc`, `profile`, `bash_logout` (`/etc/skel`) | Ubuntu 22.04's bash package | GPL-3.0-or-later | `LICENSES/GPL-3.0.txt`, `LICENSES/ubuntu/bash.copyright` |
| `internal/shell/skel/root.bashrc`, `root.profile` | Ubuntu 22.04's base-files package | GPL-2.0-or-later | `LICENSES/GPL-2.0.txt`, `LICENSES/ubuntu/base-files.copyright` |
| `/etc/crontab` in `internal/shell/fill.go` | Ubuntu 22.04's cron package | the terms in the package's copyright file | `LICENSES/ubuntu/cron.copyright` |
| `internal/shell/skel/postgresql.conf` | PostgreSQL 16's `postgresql.conf.sample` | PostgreSQL Licence | `LICENSES/PostgreSQL.txt` |
| `internal/world/gitskel/hooks/*.sample` | Git's sample hooks | GPL-2.0-only | `LICENSES/GPL-2.0.txt`, `LICENSES/ubuntu/git.copyright` |
| `internal/k8s/k3s/*.yaml` | k3s v1.28.5+k3s1's packaged manifests | Apache-2.0 | `LICENSES/Apache-2.0.txt` |
| GNU grep's help and version text in `internal/shell/greptext.go` | Ubuntu 22.04's grep package | GPL-3.0-or-later | `LICENSES/GPL-3.0.txt`, `LICENSES/ubuntu/grep.copyright` |

Each plug-in's header says where its copied files come from.
