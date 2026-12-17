# Changelog

A release is a tag `v<version>` on `main`. Pushing it runs
`.github/workflows/release.yaml`, which publishes the chart to
`oci://ghcr.io/samma-io/charts/samma-operator` and the images to
`ghcr.io/samma-io/samma-{operator,api,bridge}` (README, "Releases").

## Unreleased

- New scanner `basic-scanner` (samma-io/samma-basic-scanner), in the `default`, `detect` and `all`
  profiles. A cluster that already has a `scanner-profiles` ConfigMap keeps it: add the name there.

## 0.2.15

- `samma-agent` called the api at `samma-api:8080`; the Service is named `api`, so every job ended
  in "could not start the scan".

## 0.2.14

- New optional component, `samma-agent` (`agent.enabled`, off by default), for a cluster samma.io
  cannot reach. It claims due targets from samma.io with a scanner key, runs them through the api,
  posts the scan messages back and removes the Scanners when their Jobs are done. README, "Agent".
- Headless-browser scanner support (operator#57): `ScannerSpec.browser` gives a scanner its own
  resources (`scanners.browser.resources`, default 250m/512Mi requests, 1/1Gi limits), a
  memory-backed `/dev/shm` (`scanners.browser.shmSize`, 256Mi) and `BROWSER_NO_SANDBOX=1`; no
  capability is added. `external-resources-scanner` is in the table but not yet in the profiles or
  `scanners.detectScanners`. README, "Headless-browser scanners".

## 0.2.13

- Prometheus scraping for the bridge and the api. `metrics.podMonitor.enabled` (off by default)
  adds PodMonitors for the bridge (`:9100/metrics`) and the api (`:8080/metrics`), and
  `networkPolicies.metricsClients` lists the NetworkPolicyPeers allowed to reach the api for it.
  README, "Prometheus metrics".
- The operator serves Prometheus metrics on `:8080/metrics`, the port its Deployment and Service
  already declared: Scanner events handled and rejected by reason, scan Jobs created, running and
  waiting, bad Job outcomes, the queue length, the time of the last queue tick, and target
  registrations on samma.io by result. `metrics.podMonitor.enabled` scrapes it too. No label
  carries a target or a tenant id.
- The bridge exposes `samma_bridge_nats_connected` and `samma_bridge_db_connected`. A lost NATS
  connection and a TimescaleDB that was never reached, or was lost, were only visible in the log.

## 0.2.12

- The bridge now stores the run summaries (`kind: run`) in TimescaleDB. A
  v2 run message carries `target` but no top-level `host`, so its row had no
  host, the tenant check refused it ("Dropped row for None"), and only
  findings reached `scan_results`. `legacy_row` now falls back to `target`.
- Detect scanners default to 2.0.5 (`scanners.detectTag`). tls-scanner also
  tries handshakes pinned to TLS 1.0 and 1.1 and reports the accepted ones as
  `SAMMA-TLS-PROTOCOL-DEPRECATED` (2.0.4). http-headers-scanner reports a
  version in `Server`/`X-Powered-By` and cookies set without Secure, HttpOnly
  or SameSite, recording cookie names only (2.0.5).
- An opted-in Ingress host that resolves to a private address, or does not resolve, is still not
  scanned by the operator, but it is now registered on samma.io too. samma.io lists it as not
  scanned and unreachable and starts no scanners, so a cluster's targets all show up there.
- `clusterName` (empty by default) names the cluster on samma.io. The operator, the api and the
  collector send it as `X-Samma-Cluster` (with `X-Samma-Version`). samma.io's Clusters page lists
  the cluster as Ready or Down, and the targets the operator registers show which cluster added
  them. The collector's `samma_collector_info` gains a `cluster` label, and the Grafana dashboard
  gains a Cluster panel. The render fails on an invalid name. README, "Name the cluster".
- The operator and the api register targets on samma.io with `PUT /api/v1/targets` (one target per
  profile and value) instead of `POST`, which created a duplicate on every Ingress event.
- New component, the **collector** (`collector/`, image `ghcr.io/samma-io/samma-collector`, chart
  `collector.enabled`, off by default). It reads the results that samma.io holds for this cluster's
  opted-in Ingress hosts through the read API (`/api/v1/targets`,
  `/api/v1/targets/<id>/results`) with a read-only token. It serves them as Prometheus metrics
  (`samma_findings{target,scanner,severity}`, last scan time, outcome, collector health) on
  `:9100/metrics`, and writes one JSON line per finding of a new run to stdout, without evidence.
  It comes with an optional ServiceMonitor and a Grafana dashboard
  (`helm/samma-operator/dashboards/samma-findings.json`, optionally as a sidecar ConfigMap), and a
  `samma-collector` NetworkPolicy. It uses the standard library only. README, "Collector".
- README: upgrade with `--reset-then-reuse-values`, not `--reuse-values`, which skips the chart's
  defaults for new keys. Turning on `collector.enabled` from 0.2.11 that way failed to render.

## 0.2.11

- The bridge can write to a TimescaleDB outside the release:
  `bridge.externalDatabase` (`host`, `port`, `db`, `user`, `existingSecret`,
  `sslmode`) with `timescaledb.enabled=false`, plus
  `networkPolicies.externalDatabase` for its egress. This lets the scanners
  run in a cluster of their own while the database stays with the dashboard.
  The bridge then skips its schema setup (new `DATABASE_SETUP`, default
  `true`), so an INSERT-only login is enough.
- `api.service.type` (`ClusterIP` or `NodePort`), `api.service.nodePort` and
  `networkPolicies.apiClientCidrs` let a caller outside the cluster reach the
  API. A NodePort Service uses `externalTrafficPolicy: Local`.
- Defaults are unchanged: the default render is identical.

## 0.2.10

- The bridge's `/metrics`, `/healthz` and `/readyz` listener now takes IPv6
  as well as IPv4. It listened on `0.0.0.0`, which in Python is IPv4 only. On
  an IPv6 or IPv6-first dual-stack cluster a pod's address is IPv6 and the
  kubelet probes that address, so the readiness probe was refused, the
  bridge never became ready and a Helm install with `--wait` timed out. It
  now listens on `::` with IPv4-mapped addresses, falling back to `0.0.0.0`
  when the kernel has no IPv6. Found on an Ankra Cloud k3s cluster.
- The API's gunicorn binds `[::]:8080` when the kernel has IPv6, for the
  same reason. NATS was not affected: Go listens on both families for
  `0.0.0.0`.

## 0.2.9

- `scanners.allowed` (`SAMMA_ALLOWED_SCANNERS`) limits which scanners the
  operator runs. It is checked where every Scanner becomes Jobs and
  CronJobs, so it holds whatever asks: a Scanner made by hand, an Ingress's
  `profile` annotation, or its `scanners` annotation, which never went
  through the tier ConfigMap. A refused scanner gets a `ScannerNotAllowed`
  event and is skipped; a Scanner left with none is refused. When the
  operator starts with a narrower list, the CronJobs of a refused Scanner are
  deleted and the queue deletes, instead of resuming, a waiting Job of a
  scanner that is no longer allowed. Empty, the default, allows every
  scanner, as before. Use it where some scans are not acceptable, for
  example a cloud provider whose terms forbid port scanning from its
  network.
- Scanner create and resume now delete the Scanner's CronJobs when its spec
  is refused, as update already did.

## 0.2.8

- Scan pods can reach the cluster's own ingress controller. Where the
  LoadBalancer address in front of it is a VIP (`ipMode` `VIP` or unset:
  MetalLB, kube-vip, k3s ServiceLB, most cloud load balancers without PROXY
  protocol), kube-proxy delivers in-cluster traffic for that address straight
  to the controller's pods. The `samma-scanners` policy refused those as
  private addresses, so the HTTP scanners failed with "Connection refused" and
  the port and SSH scanners reported open ports as closed. Scans that started
  in the second before kube-router programmed the pod's policy got through,
  which hid it. The new `networkPolicies.ingressControllers` value (default:
  Traefik's `web`/`websecure` and ingress-nginx's `http`/`https` container
  ports, in any namespace) opens exactly those pods and ports; every other
  private address stays closed. Found on a k3s cluster behind a Hetzner load
  balancer without PROXY protocol.
- The bridge no longer drops the first scan of a new Scanner. It listed
  Scanners at most every `SCANNER_CACHE_SECONDS` (30) and dropped a message
  whose target was not in that list, so a Scanner created inside the window
  lost its first scan for good and the next attempt was the scheduled run.
  A target the cached list lacks now re-lists once before the message is
  refused, at most once a second, so a pod that floods NATS with unknown
  targets costs one list a second. Found by the k3d end-to-end test.
- Detect scanners default to 2.0.3 (`scanners.detectTag`): a scanner waits up
  to 10 seconds for its network before scanning, and an unroutable IPv6
  address no longer hides the IPv4 answer.

## 0.2.7

- `scanners.maxConcurrentScans` now holds for scheduled runs. With a limit
  set, the CronJobs create their Jobs suspended; on every queue tick the
  operator launches the queued first Jobs, then resumes suspended scheduled
  Jobs, oldest first, in the slots left. Before, the CronJob controller
  started them on its own, so a profile's CronJobs against one host fired
  together whatever the limit. A suspended Job holds no slot; its
  `activeDeadlineSeconds` starts when it is resumed. `0` still removes the
  limit, and then CronJob Jobs start unsuspended as before.
- `scanners.defaultSchedule` (env `SAMMA_IO_WEEKLY_SCHEDULE`) sets the
  schedule of every Scanner without a `scheduler`; empty keeps weekly
  `0 0 * * 0`. The chart refuses a value that is not five cron fields or an
  @-macro, and the operator falls back to weekly for one set by hand.
- The minute of a default schedule is derived from the CronJob's name
  instead of the target, so the scanners of one target spread over the hour.
- The resume handler reconciles each Scanner's CronJobs after an operator
  restart, so an upgrade reaches existing Scanners without editing them.
  Upgrading from 0.2.6 therefore recreates every CronJob on the default
  schedule once (new minute, suspended Jobs).

## 0.2.6

- `nats.enabled` (default `true`) gates the bundled NATS: its Deployment,
  Service, `nats-config` ConfigMap, `samma-nats-auth` Secret and the
  `samma-nats` NetworkPolicy. With `false` the operator, the bridge and the
  scanner Jobs and CronJobs use the NATS at `config.natsUrl`; with
  `nats.auth.enabled` on, `nats.existingSecret` must hold the scanner and
  bridge passwords that NATS accepts. `networkPolicies.externalNats` opens
  the bridge's and the scanners' egress to it (README, "External NATS").
  Renders with the defaults are unchanged (operator#2).
- nmap and nikto move to the rebuilt images `ghcr.io/samma-io/nmap:sha-6e0042c`
  and `ghcr.io/samma-io/nikto:sha-362c174` (no shell, no sudo, uid 1000). The
  `sammascanner/*:v0.2` images produced no results under the 0.2.x pod
  security context, since uid 1000 had no sudoers entry. The chart pins them
  through the new `scanners.classicTags`, rendered as
  `SAMMA_SCANNER_IMAGE_NMAP` / `SAMMA_SCANNER_IMAGE_NIKTO` like the detect
  images (`scanners.imagePrefix`, `scanners.imageTag` and `scanners.images`
  still apply); the raw manifest carries the same two variables.
- nikto runs with `allowPrivilegeEscalation: false`. nmap keeps it only for
  `scanners.nmapRawSockets=true`, where the image's NET_RAW-capable
  `nmap-raw` copy needs it (samma-io/nmap#6); the default (unprivileged) mode
  works without sudo (operator#38).

## 0.2.5

Fixes found upgrading a live install to 0.2.4.

- The bridge crashed on start: the SQL that creates `samma_reader` used
  `DO $ ... END $;` instead of `$$` dollar quotes, which Postgres rejects. A
  unit test now checks the quoting (`bridge/tests/test_sql.py`).
- TimescaleDB uses `strategy: Recreate`. With a rolling update the new pod
  could not attach the ReadWriteOnce volume while the old one still ran on
  another node, and the rollout hung.
- The release's raw manifest is rendered with `--no-hooks`: 0.2.4's included
  the pre-delete cleanup Job, which `kubectl apply` runs at once and which
  deletes every Scanner. Do not apply the 0.2.4 raw manifest as is.

## 0.2.4

The same code as 0.2.3. The 0.2.3 release workflow published the chart and
images but failed at rendering the raw manifest (the chart now requires an
API token), so it has no GitHub release. The workflow renders the raw
manifest with `api.existingSecret=samma-api-token` (create that Secret before
applying it) and the install line names `api.token`. Use 0.2.4.

## 0.2.3

Security hardening from the samma.io audit, plus the detect 2.0.2 scanners.
**Breaking for installs:** the chart now needs `api.token` (or
`api.existingSecret`), and the new NetworkPolicies and Ingress namespace
filter change what can reach and what gets scanned; see "Upgrading" below.

- Scanner targets are validated, and Job and CronJob bodies are built as
  objects, never from text templates, so a target cannot inject into a pod
  spec (operator#11, operator#19; #5, #20, #10).
- Jobs, CronJobs and ScanReports are keyed by the tenant's `samma_io_id` as
  well as the target, so two tenants scanning the same host never share a
  scan or its `SAMMA_IO_ID` (operator#14; #23, #10).
- The API requires `Authorization: Bearer <SAMMA_API_TOKEN>` on every route
  except `/health`, `/ready` and `/metrics`, and refuses to start without the
  token. The chart reads it from `api.token` or `api.existingSecret`
  (operator#15, operator#24; #25, #26).
- The bridge stores a TimescaleDB row only when its target and `samma-io.id`
  match a current Scanner, so a pod on NATS cannot plant results for a
  tenant it is not scanning (operator#12; #27).
- The bridge creates the read-only NOLOGIN role `samma_reader` (SELECT on
  `scan_results`) on every start; the `samma-timescaledb` NetworkPolicy lets
  only the bridge and `networkPolicies.timescaledbClients` reach 5432
  (operator#13; #30).
- Opted-in Ingresses create Scanners only in the operator's own namespace,
  plus `ingress.watchNamespaces` (`"*"` for all) (operator#16; #28).
- The `samma-io` namespace carries PodSecurity `enforce: baseline`,
  `warn: restricted`; the `samma-api` NetworkPolicy lets only the namespace
  and `networkPolicies.apiClients` reach 8080; NATS monitoring on 8222 is off
  unless `nats.monitoring: true` (operator#17; #31).
- Grafana setup has no default credentials (`GRAFANA_USER`,
  `TSDB_PASSWORD` required); nats and timescaledb images are pinned by
  digest (operator#18; #21).
- detect scanners move to `2.0.2` (`scanners.detectTag`): schema v2 plus
  traceroute `--`, no `file://` redirects and a safe `PARSER` file name
  (samma-io/detect#10, samma-io/detect#12).

### Upgrading

- Set `api.token` (or `api.existingSecret`) and give the dashboard the same
  value as `OPERATOR_API_TOKEN`.
- List the dashboard's namespace in `networkPolicies.apiClients` and
  `networkPolicies.timescaledbClients`, and give it a login role that is a
  member of `samma_reader`.
- Add any namespace whose Ingresses should still be scanned to
  `ingress.watchNamespaces`; Scanners made earlier for other namespaces stay
  until deleted by hand.

## 0.2.2

Found by the first soak of 0.2.1 on a Cilium cluster behind Traefik. Pull
request samma-io/operator#10.

- The operator touches only the Ingresses that carry
  `samma-io.alpha.kubernetes.io/enable`. The Ingress handlers are filtered
  on the annotation, and kopf's diff-base annotation
  (`kopf.zalando.org/last-handled-configuration`) is stored on those
  Ingresses only; 0.2.x wrote it on every Ingress in the cluster. A
  leftover is removed the next time such an Ingress changes.
- `http-headers-scanner` Jobs get `PORT=443` next to `HTTPS=True`. detect up
  to 2.0.1 let `config.yaml`'s `port: 80` win over the HTTPS default, so the
  scanner completed a TLS handshake on port 80 and judged the proxy's 404
  (fixed on the detect side in samma-io/detect#9).
- The `filebeat` and `live` ConfigMaps of the legacy `base` scanner are
  created only with `scanners.legacyBaseScanner: true`
  (`SAMMA_LEGACY_BASE_SCANNER`); nothing else uses them.
- The bridge prints the release it belongs to from `SAMMA_VERSION`, which
  the chart sets from `appVersion` (the raw manifest sets it by hand);
  0.2.1 still said 0.2.0.

## 0.2.1

Pull request samma-io/operator#9.

- The operator, bridge, API and NATS pods run as uid 1000 (values
  `operator.runAsUser`, `bridge.runAsUser`, `api.runAsUser`,
  `nats.runAsUser`), so the kubelet can verify `runAsNonRoot` and the pods
  start. 0.2.0 named the user in the images, which Kubernetes refuses with
  `CreateContainerConfigError`. The images set a numeric `USER` as well, and
  the API and NATS pods drop every capability like the others.

## 0.2.0

The first published release of the chart and the images. Pull requests
samma-io/operator#5, #6, #7 and #8.

### Scanning

- `Scanner.spec.target` is validated before anything runs: a DNS name or an
  IP literal, the same pattern in the CRD and in `target_policy.py`. Private,
  loopback, link-local and carrier-grade NAT addresses are refused unless
  `config.allowPrivateTargets` is `"true"`; `config.allowUnmanagedTargets:
  "false"` refuses a target that no Ingress in the cluster serves. Wildcard
  Ingress hosts are skipped (#5).
- Scan Jobs and CronJobs are built as objects, named
  `<scanner>[-<template>]-<target hash>`, owned by their Scanner, with
  `backoffLimit`, `activeDeadlineSeconds`, `ttlSecondsAfterFinished`, a
  concurrency limit (`scanners.maxConcurrentScans`), pod security settings
  and a hashed CronJob minute. Ingress annotation and host changes are
  reconciled. No finalizers; a pre-delete hook removes Scanners on
  uninstall (#6).
- Least-privilege RBAC: one ServiceAccount per component, scanner pods with
  no rights and no token (#6).

### Results

- `ScanReport` (`scanreports.samma.io/v1alpha1`): one object per scanner and
  target with findings, a summary and the outcome of the last run. Findings
  change only when a run succeeded. The bridge validates, dedupes and caps
  what it writes; the operator records Jobs that died before reporting (#7).
- NATS authentication with a publish-only `scanner` user and a
  subscribe-only `bridge` user; NetworkPolicies for NATS, the bridge and the
  scan pods (#7).

### Packaging

- The chart is published as OCI; the images are built for linux/amd64 and
  linux/arm64 and tagged `<version>` and `<version>-<short sha>`, with the
  digests in the release notes. Image defaults moved from
  `mattiashem/samma-operator:latest`, `sammascanner/api:latest` and
  `sammascanner/bridge:latest` to `ghcr.io/samma-io/samma-*:<appVersion>`;
  every image takes a `digest`; `pullPolicy` is `IfNotPresent`. The detect
  scanner images are pinned to `scanners.detectTag` (`2.0.0`) (#8).
- The CRDs live in `crds/`: installed before anything else, never changed by
  `helm upgrade` (README, "Upgrading") (#8).
- `acceptScanningTerms` (default `false`): the chart does not render the
  operator until it is `true` (#8).
- `api.enabled` and `timescaledb.enabled` (both default `true`). Without
  TimescaleDB the bridge writes ScanReports only. The default TimescaleDB
  password is gone: set `timescaledb.password` or
  `timescaledb.existingSecret` (#8).
- `.github/workflows/docker-publish.yml` is replaced by `release.yaml`;
  `build.yaml` also builds the bridge image (#8).
