# Operations Runbook

Use this runbook with the canonical [system architecture](architecture.md) and
[Kubernetes GitOps guide](../cyber-stack/README.md). Git is the source of truth;
Argo CD is the production reconciler and local development uses an explicit
local Kustomize context.

## Before a change

1. Initialize nested repositories with `git submodule update --init --recursive`.
2. Run `make docs-check`, `make gitops-check` and targeted component tests.
3. Confirm the registry is reachable from the build host and every Kubernetes
   node.
4. Confirm the platform control plane has materialized the required workload
   Secrets and production endpoint ConfigMap from
   `cyber-stack/platform-input-contract.yaml` without exposing their values.
5. Review the rendered diff for the exact environment slice being changed.
6. Record PostgreSQL schema manifest hashes, runtime grants and Redpanda consumer
   group offsets when those contracts change.

## Release and manual production updates

The private Jenkins `ssl-proxy-images` pipeline publishes `main` after its
delivery checks pass through the unchanged registry-directed `publish-all`
interface. For an authorized manual rebuild of the nine Kubernetes images,
publish to the repositories selected by the canonical environment without
changing Git or cluster state:

```bash
make publish ENV=prod REGISTRY_PLAIN_HTTP=1
```

`make publish` defaults to production, derives repositories and pins from the
owning Kustomize slice, and reports each pushed digest as
`MATCH` or `UNPINNED`. Use its exact bump command to record an immutable dev
digest. `UNPINNED` does not fail publication. Merge only after CI and review
pass, then apply the relevant dev slice to an explicit local context and complete
its acceptance checks. Jenkins and the Compose-only key rotator continue to use
`make publish-all REGISTRY=192.168.1.242:5000 REGISTRY_PLAIN_HTTP=1`.

Jenkins archives the release manifest and a manual bump-command report. Run
only the desired `make bump-digest-<service> ENV=prod DIGEST=<digest>` commands,
inspect the rendered diff, and commit the resulting production Kustomization
changes directly to `main` when ready. Argo CD reconciles the committed change.
Kubernetes uses the committed digest references, not the mutable commit or
`latest` registry tags.

For an Octopus recovery rebuild, start from a new recursive checkout of `main`,
run `make octopus-source-integrity`, and use a cache-free Buildx build. Load the
candidate locally and run
`make check-java-coordinator-image IMAGE=<local-candidate>` before accepting the
registry digest. The check verifies both embedded source revisions and rejects
retired cutover classes and obsolete replication/TLS validation in the JAR.
Record the digest in dev first and complete runtime acceptance there. Copy that
exact digest to production in a separate reviewed change; never rebuild between
environments. If rollback is required, revert the runtime configuration and
digest promotion together because reverting only the digest can recreate a
configuration/artifact mismatch.

### Octopus Rust production cutover

Production still runs the Scala coordinator. The
[Rust coordinator](../services/octopus-rs/README.md) implements the production
`broker-drain` workload profile. Keep the Scala workload and its image
available until the native candidate passes the
[migration gates](../advisor-plans/010-octopus-rust-file-inventory.md#prerequisite-gates).

1. Capture the current coordinator digest, consumer-group offsets, schema
   readiness and recent PostgreSQL ingestion counts. Compare the rendered
   candidate checksum with both recorded checksums in PostgreSQL. Resolve a
   mismatch through the schema executor before syncing the coordinator.
   The native proxy load path relies on migrations through
   [event-order rollups](../sql/postgres/octopus_core/01_tables/023_proxy_rollup_event_order.sql).
   A populated upgrade requires the reviewed
   [rewrite budget and write-drain window](proxy-rag-evidence-preparation.md#populated-table-maintenance-gate).
   Build the Linux amd64 candidate from a committed parent and Rust source pair.
2. Run the documented image contract, runtime smoke and Git rollback rehearsal.
   Pin the Scala rollback image and schema executor for the target schema.
   Require Scala to commit records with and without keys and write fresh
   evidence after switching back from Rust.
   Exercise PostgreSQL through a transaction-pooling PgBouncer with verified TLS,
   test each active broker lane and compare lag, memory and throughput with the
   Scala baseline. The direct-PostgreSQL smoke alone does not cover these checks.
3. Review the live Argo CD diff for unrelated app-stack changes. Promote the
   reviewed native digest after the schema executor has recorded the checksums
   expected by Octopus and Atheros Search. Keep the existing Deployment and
   Service names, one replica, `Recreate` strategy, processor profile and Kafka
   group IDs. Remove `JAVA_TOOL_OPTIONS` in the same change.
4. Verify the ready pod uses the native image, PostgreSQL and enabled processors
   report ready, groups continue committing offsets, and PostgreSQL receives
   new evidence after the native pod's ready timestamp. Verify Atheros Search
   passes `/readyz` on the upgraded schema. If ingestion stalls or readiness
   regresses, restore the rehearsed Scala digest and its JVM configuration
   together through Git. Keep the runtime checksums aligned with the schema
   recorded by the executor and verify Scala resumes from the committed offsets.

To rehearse with the target schema and a specific Scala image, run the
[G4 smoke script](../scripts/octopus_g4_smoke.py) with the pinned Rust digest,
`--rollback-digest` and `--schema-executor-digest`. With the executor digest
supplied, the smoke uses the working checkout's canonical Octopus checksum
for both runtimes. Use `--candidate-source` to point to a clean checkout of
the exact parent revision used to build the published Rust image when that
revision differs from the rehearsal checkout.

Use the existing read-only PostgreSQL metrics account to verify fresh writes.
Run this query in a read-only transaction through PgBouncer and set
`cutover_at` in `psql` to the native pod's UTC ready timestamp. Repeat the
query after traffic advances. A nonzero and increasing count with a newer
`newest_row` confirms that PostgreSQL is recording fresh ingestion.

```sql
SELECT count(*) AS rows_since_cutover, max(first_seen_at) AS newest_row
FROM octopus_core.ingestion_evidence
WHERE first_seen_at >= :'cutover_at'::timestamptz;
```

For an Octopus schema checksum failure, compare the configured
`POSTGRES_SCHEMA_MANIFEST_SHA256` with the canonical
[Octopus manifest](../sql/postgres/octopus_core/manifest.yaml) and the
`octopus_core.schema_readiness` row. Inspect the schema executor hook result
in the data-plane Application's last sync operation; `Synced` alone does not
prove that the hook ran. An apply-strategy sync or a resource-selective sync
skips hooks. Recovery uses a full application sync with the hook strategy at
the approved Git revision so the schema executor applies pending migrations
and records readiness before the app-stack proceeds. Keep the runtime checksum
check enabled and verify that the executor completes, the recorded checksums
match, and Octopus becomes ready.

If an older attested database has no per-file migration ledger, the executor
requires a trusted checksum baseline under
[Octopus baselines](../sql/postgres/octopus_core/baselines/) before adopting
historical migrations. Add the baseline from the attested manifest's exact
file checksums, validate it, and promote the rebuilt schema executor image
through the normal reviewed digest workflow.

## Health and readiness

| Component | Check | Interpretation |
|---|---|---|
| Proxy | `GET /health` on admin port `3002` | Process and tunnel health |
| Proxy | `GET /ready` on admin port `3002` | Required runtime dependencies are ready |
| UDP frontdoor | `GET /health` on host-local `3003` | Frontdoor process and backend status |
| Octopus | `GET /live` on `8081` | HTTP process liveness |
| Octopus | `GET /ready` on `8081` | PostgreSQL and enabled processor readiness |
| Octopus | `GET /metrics` on `8081` | Prometheus text metrics |
| Octopus Service | `GET /live` on `ssl-proxy-java-coordinator:8080` | Service port `8080` routes to pod target port `8081` |
| Octopus Service | `GET /ready` on `ssl-proxy-java-coordinator:8080` | Service-routed dependency readiness |
| Octopus Service | `GET /metrics` on `ssl-proxy-java-coordinator:8080` | Service-routed Prometheus metrics |
| Atheros Search | `GET /healthz` on `8080` | Process liveness |
| Atheros Search | `GET /readyz` on `8080` | PostgreSQL, schema, vector and embedding readiness |
| Atheros Search | `GET /v1/etl/health` | Worker/job ETL snapshot |
| Prometheus | `GET /-/ready` on `9090` | Prometheus ready |
| Grafana | `GET /api/health` on `https://gateway.rclabs.uk:30000` from the LAN | Grafana process ready |

Atheros Search creates its OTLP gRPC exporter and SDK provider at startup from
the standard `OTEL_EXPORTER_OTLP_*` variables. A successful readiness response
does not prove collector reachability or trace retention.

## Wiretrap canonical address and cutover

Wiretrap uses one wired NIC. `192.168.1.242` is the canonical DHCP-reserved
address for MAC `64:1c:67:ed:d0:1d`; `192.168.1.221` is a transitional manual
address and must remain active only until every dependency has moved.

| Interface | Canonical value |
|---|---|
| Server | `SERVER_IP=192.168.1.242` |
| Registry | `192.168.1.242:5000` |
| K3s API | `https://192.168.1.242:6443` |
| External PostgreSQL SQL | `192.168.1.242:4000` |

Keep the router forward disabled throughout the cutover. Before changing the
host, confirm that `.242` is reserved to the wired MAC and that DMZ-host mode,
WAN administration, UPnP/NAT-PMP and public IPv6 exposure are disabled. With
root evidence, bring the root and image filesystems below 80% by removing only
approved unused caches or images. Do not remove active images, registry data,
PostgreSQL data, Jenkins data or named volumes without separate approval.
Use the read-only `make pvc-audit` report and the
[platform storage runbook](platform-storage-operations.md) before approving any
volume or registry cleanup.

Retain recoverable copies of the NetworkManager `netplan-enp2s0f0` profile,
K3s configuration, firewall rules, Compose runtime configuration, PostgreSQL
container inspection and every kubeconfig. Keep both addresses active while
staging, and keep an independent administrative session open.

The platform and network owners perform the cutover in this order:

1. Set K3s `node-ip` and `tls-san` to `192.168.1.242` through the platform-owned
   host workflow, allow its controlled restart, and verify the API certificate,
   node `InternalIP`, CNI, ServiceLB and Traefik before continuing.
2. Rebind the untracked CI registry and Jenkins runtime to `.242`, preserving
   their named volumes. Configure K3s/containerd to trust the exact plain-HTTP
   authority `192.168.1.242:5000`, then prove the registry API and a CRI pull.
3. Have the platform owner provision or update the external PostgreSQL 16
   endpoint for database `sync`, preserving backups and verified TLS. Do not
   deploy it through Kubernetes; use the repository-managed host definition in
   the [Wiretrap PostgreSQL host guide](postgres-host.md).
4. Through the platform prerequisite workflow, update the non-secret
   `ssl-proxy-prod-postgres-endpoint` host, port, database, TLS mode and TLS
   server-name values to the approved endpoint. Do not patch the ConfigMap
   interactively.
5. Merge the reviewed repository address change to `main` and let Argo CD
   reconcile the digest-identical `.242:5000` image references. Require
   `ssl-proxy-prod-bootstrap`, `ssl-proxy-prod-data-plane` and
   `ssl-proxy-prod-app-stack` to report `Synced/Healthy`.
6. Update local and remote kubeconfigs to the certificate-validated
   `https://192.168.1.242:6443` endpoint.
7. Remove only `192.168.1.221/24` and its explicit default route from the
   active NetworkManager profile. Preserve `ipv4.method=auto`, renew the
   reserved `.242` lease, and confirm `.221` is absent before ending the
   recovery session.
8. Apply the reviewed host policy described below, then enable only router
   IPv4 TCP `80 -> 192.168.1.242:80` after every gate passes.

Immediately disable the router forward on rollback. Before `.221` is removed,
restore the prior Git, K3s, registry and PostgreSQL settings. After its removal,
restore the saved NetworkManager profile through the working `.242` session or
physical console, then revert dependent endpoints.

## Phase-one default-deny Internet edge

Phase one makes K3s's bundled Traefik a route-free IPv4 edge on the wired node
address `192.168.1.242`. It publishes no application or hostname and configures
no redirect, certificate resolver or trusted forwarding proxy. Arbitrary HTTP
and HTTPS requests must receive only Traefik's generic `404`; HTTPS may present
Traefik's default self-signed certificate on the LAN. Only HTTP is staged for
WAN forwarding; WAN HTTPS remains closed.

Ownership is split deliberately:

- this repository and the platform bootstrap Application own
  `HelmChartConfig/traefik`, workload listener containment, Prometheus rules and
  the workload AppProject allowlist;
- the platform team owns K3s, ServiceLB, the node firewall, reserved wired
  address, access-log delivery and live reconciliation evidence;
- the network owner owns router forwarding, DMZ-host behavior, WAN
  administration, UPnP/NAT-PMP, public DNS and the independent external test.

Router TCP forwarding must remain disabled until every gate below has recorded
evidence. Repository or Kubernetes readiness cannot substitute for node and
router evidence.

### Node-firewall gate

Record the exact trusted LAN and WireGuard administration CIDRs, K3s pod and
Service CIDRs, active CNI interfaces, and router-facing interface before
reviewing a ruleset. Do not copy example CIDRs from another K3s installation.
The effective host policy must:

1. allow established and related traffic and the IPv6 control traffic required
   for correct link operation;
2. preserve the discovered K3s pod, Service and CNI traffic;
3. allow public IPv4 TCP 80 and preserve the existing WireGuard UDP 443
   host-port exception;
4. allow HTTPS 443, SSH, Kubernetes API 6443, registry 5000, Argo CD NodePorts,
   metrics, 3000 and 8080 only from the recorded trusted LAN/WireGuard sources;
   allow Grafana NodePort 30000 only from the recorded trusted LAN CIDRs;
5. deny WAN TCP 443, every other WAN-initiated flow and every unsolicited IPv6
   inbound flow.

The platform owner must retain a recoverable copy of the previous ruleset and
verify an independent administrative session before activation. Record the
post-change ruleset, `ss -lntu` listener inventory and successful K3s pod/Service
connectivity. If this evidence is absent or ambiguous, the rollout is blocked.

### Grafana LAN access

Grafana is available only to the trusted LAN at
`https://gateway.rclabs.uk:30000`. The LAN DNS view must resolve
`gateway.rclabs.uk` to `192.168.1.242`; public DNS and the Cloudflare tunnel do
not route Grafana. The platform-owned node firewall must allow TCP 30000 only
from the recorded trusted LAN CIDRs and reject it on WAN-facing and IPv6
interfaces. Do not add a router forward for TCP 30000.

After Argo CD reports the data-plane Application healthy, verify from a LAN
client that `curl --fail --cacert <trusted-ca-file> https://gateway.rclabs.uk:30000/api/health`
returns successfully. Verify from an independent network and every public IPv6
address that TCP 30000 is closed. The Grafana Service uses
`externalTrafficPolicy: Local` so the CNI policy receives the LAN client source
address; retain the Grafana NetworkPolicy and record a successful enforcement
probe.

### Router gate

Reserve `.242` for the wired node. Confirm that DMZ-host mode, router WAN
administration, UPnP and NAT-PMP are disabled and that public DNS has no AAAA
record for the edge. When all repository, reconciliation, firewall, logging and
LAN reachability gates pass, add only IPv4 TCP `80 -> 192.168.1.242:80`. Do not
forward TCP 443 or add a UDP forward as part of this change.

### Pre-forward verification

Run the repository gates and inspect live state without changing it:

```bash
make gitops-check
python3 -m unittest scripts.tests.test_check_gitops -v
kubectl --context "$KUBE_CONTEXT" -n prod-ssl-proxy get services -o wide
kubectl --context "$KUBE_CONTEXT" -n kube-system get daemonsets -l svccontroller.k3s.cattle.io/svcname -o wide
kubectl --context "$KUBE_CONTEXT" get ingress -A
kubectl --context "$KUBE_CONTEXT" api-resources --verbs=list -o name
kubectl --context "$KUBE_CONTEXT" -n kube-system get helmchartconfig traefik -o yaml
kubectl --context "$KUBE_CONTEXT" -n kube-system get deployment traefik -o yaml
kubectl --context "$KUBE_CONTEXT" -n kube-system get service traefik traefik-metrics -o yaml
```

The evidence must show:

- `enp2s0f0` has only `192.168.1.242`, with one DHCP default route; the K3s
  node `InternalIP`, API certificate SAN and Traefik `External-IP` are `.242`;
- every production application Service is `ClusterIP` or headless, except
  `ssl-proxy-telemetry-grafana-lan`, which exposes only HTTPS on fixed NodePort
  30000 and is allowed only from the recorded trusted LAN CIDRs; the only
  healthy ServiceLB listener is the intended Traefik TCP 80/443 LAN edge;
- no Ingress, Gateway, HTTPRoute, IngressRoute or Middleware exists;
- Traefik has no routing-provider, dashboard, HTTP/3, redirect or certificate-
  resolver argument; its Service is IPv4 `SingleStack` with
  `externalTrafficPolicy: Local`;
- access logs arrive in Loki, Prometheus scrapes the `traefik-edge` job, and the
  three `TraefikEdge*` alert rules are loaded and visible;
- requests from a LAN client to both entrypoints return `404`, the observed
  client address matches that client rather than a spoofed forwarding header,
  and each request has a matching JSON access-log record;
- `192.168.1.242:5000/v2/` responds, a CRI image pull succeeds, PostgreSQL accepts
  password-authenticated verified-TLS clients on `.242:4000`, all workloads are healthy, and the
  Atheros Sensor image-pull failure is resolved.

Use arbitrary Host values for the LAN response check:

```bash
curl -sS -o /dev/null -w '%{http_code}\n' -H 'Host: phase-one.invalid' http://192.168.1.242/
curl -k -sS -o /dev/null -w '%{http_code}\n' -H 'Host: phase-one.invalid' https://192.168.1.242/
curl -sS -o /dev/null -w '%{http_code}\n' -H 'X-Forwarded-For: 203.0.113.9' -H 'Host: phase-one.invalid' http://192.168.1.242/
```

All three commands must print `404`. Any other HTTP status is a blocker.

### Immediate external verification and rollback

Immediately after the network owner enables forwarding, test from a genuinely
independent network. Require IPv4 TCP 80 to return Traefik's generic `404`, and
verify TCP 443, 3000, 5000, 6443, 8080, 9100, 18080 and every inventoried Argo
NodePort are closed. Probe every supplied global IPv6 address and confirm
unsolicited connections fail. Correlate the HTTP probe with Loki access logs
and Traefik metrics; the `TraefikEdgeUnexpectedResponse` alert must remain
clear.

Disable the router forward immediately if any application response,
dashboard, unexpected open port, unlogged request, public IPv6 listener or
non-404 edge response is observed. Router-forward removal is the first and
fastest rollback; afterward, revert the responsible Git commit and let Argo CD
reconcile. Do not repair the edge with an interactive Kubernetes patch.

Any future application publication is a new security change, not an extension
of this phase. Its review must approve hostname ownership, a trusted TLS
certificate, authentication and MFA expectations, middleware ordering and the
minimum AppProject route authorization before a route kind can be allowed.

## Read-only diagnostics

```bash
export KUBE_CONTEXT="$(kubectl config current-context)"
make kube-context-check
make stack-health ENV=prod REGISTRY_PLAIN_HTTP=1
```

The targets default to `ENV=prod` and the active context, and prominently print
the resolved context, API server and namespace. Set `KUBE_CONTEXT` only when an
explicit override is required; `kube-context-check` rejects missing contexts
before any health query. Context names are host-local, so do not copy a
workstation context name into a server command. Inspect available names with
`kubectl config get-contexts -o name`, or export the active context as shown
above to keep one selection across an incident session. Set `KUBECTL` to an
absolute executable path when the host does not use the default `kubectl`.
The recovery report renders all canonical slices,
reports Git and production Argo revisions, inventories desired and live images
including init containers and runtime IDs, lists required platform object and
key presence without values, and includes workload health and recent warnings. It prints the
whole report before returning nonzero for blockers. That nonzero result means
the read-only command detected recovery blockers; it does not mean the reporting
command malfunctioned. Unmanaged debug pods and pods owned by superseded
ReplicaSets remain visible as informational evidence, while unhealthy pods and
runtime-image drift under the current desired controller remain blockers.
Registry tag lookup failure is reported as `UNKNOWN` and does not by itself fail
recovery. Dev reports skip Argo because dev Applications are prohibited on the
production controller.

Capture the report with incident timestamps and do not paste Secret values into
tickets. Do not use interactive edits, patches, scaling or restarts to repair
drift. Correct Git or the platform prerequisite and let Argo CD reconcile it.

The current recovery incident is blocked by missing platform-owned Secrets,
not by first-party publication. Republishing `$TAG` or `latest` cannot satisfy
that contract. Have the platform declarative control plane run its atomic Vault
KV-v2 sync for the contract, including the PostgreSQL owner/runtime accounts,
CA bundles, the PgBouncer listener certificate/key bundle, PgBouncer user list
and Loki htpasswd preflight, then rerun
`make stack-health`; do not create or patch the Secrets interactively. Existing
pending pods recover through kubelet retries and Argo CD self-healing. Do not
restart, patch or scale workloads to force reconciliation.

The production recovery report queries only object type and key names from the
contract and suppresses every value. It reports a missing object or missing
key separately. A successful report therefore proves that prerequisites are
present, but the platform workflow remains responsible for cryptographic,
identity and grant validation.

For a reviewed `main` revision, Jenkins runs the equivalent read-only gate:

```bash
make production-gate PRODUCTION_GATE_REVISION="$(git rev-parse HEAD)"
```

The caller must use the Vault-provisioned read-only kubeconfig. The gate waits
up to 30 minutes for `ssl-proxy-prod-bootstrap`,
`ssl-proxy-prod-data-plane` and `ssl-proxy-prod-app-stack` to report that exact
full SHA as `Synced/Healthy`. It never promotes image digests. A stale revision,
missing Application, unhealthy status or timeout is a failed release check.

## Data-plane checks

Before its JVM starts, the coordinator waits for every declared Redpanda topic
with the partition and replica counts in the
[topic manifest](../cyber-stack/base/platform-config/configmap.yaml).
If `wait-for-redpanda-topics` is still running, inspect the Redpanda initialization
hook and compare the live topic inventory with that manifest. This gate protects
fresh startup while the topic bootstrap hook is still creating topics.

1. Confirm the frontdoor sees packets and pins clients to a healthy backend.
2. Confirm the proxy publishes to Redpanda and its local outbox is not growing.
3. Confirm `sync.scan.request` consumer lag is moving.
4. Confirm `proxy.payload_audit` lag is moving when the proxy publishes audits,
   and that `proxy.payload_audit.dlq` is not growing.
5. Confirm Octopus writes topic/partition/offset ingestion evidence in
   `octopus_core`.
6. Confirm `sync.oracle.load` and `sync.oracle.result` progress as PostgreSQL work and
   results; the names do not indicate Oracle.
7. Confirm the sensor publishes `wireless.audit` and the matching
   `sync.scan.request` without database credentials.
8. Confirm `search_documents` and `embedding_jobs` exist before enabling Search
   workers, then check leases, terminal failures and vector counts.

### Proxy event audit

- Proxy classification describes a heuristic destination category. Check the
  independent `blocked` flag and policy `reason` before interpreting an outcome.
  Unmatched hosts now use `unknown`; retained events keep their original category.
- `proxy_blocked_host_rollups.blocked_bytes` is an estimate for emitted blocked
  attempts, not transferred bytes or proven bandwidth savings. The producer
  emits `blocked_bytes_delta_approx` per event. Deploy Octopus before the proxy
  so its transformer understands that field. After both are deployed and
  `proxy.events` jobs drain, run the guarded
  [rollup rebuild](../scripts/rebuild-proxy-blocked-bytes.sql). It refuses to
  run if retained blocked events do not cover every rollup attempt.
- Recheck tunnel pairs with the read-only
  [completeness query](../ops/sql/proxy-tunnel-completeness.sql) for a window
  inside the retained event range after proxy jobs drain. An open-only or
  close-only row is incomplete evidence; do not infer dropped traffic or
  calculate session duration from it.
- Payload audit is off by default (`PAYLOAD_AUDIT_ENABLED=false`) and is not
  enabled in the production proxy deployment. When explicitly enabled, only
  forwarded plaintext HTTP requests on port 80 with allowed methods and
  content types qualify. The capture inspects at most the first 4096 bytes of
  a connection;
  `CAPTURE_PLAINTEXT_PAYLOADS` is independent. The
  `octopus_core.proxy_payload_audit` table holds metadata, not HTTP bodies.
  Check the setting, eligible traffic, topic, consumer, and DLQ before
  interpreting an empty table.

## Common incidents

### WireGuard handshake fails

- Verify the client profile matches the direct or shim endpoint.
- Check public UDP `443`/`51820`, frontdoor health and backend configuration.
- Confirm server, peer and preshared keys match the staged generation.
- Check MTU; obfuscated framing requires room for its overhead.

### Proxy healthy but no audit data

- Check `SYNC_REDPANDA_BOOTSTRAP_SERVERS` in the rendered Kustomize output.
- Inspect proxy outbox growth and publisher health.
- Verify Redpanda topic bootstrap and ACLs.
- Inspect Octopus consumer membership, committed offsets, per-partition lag,
  processor state and DLQ growth.

### Sensor has no events

- Confirm Linux monitor mode, interface name, regulatory domain and channel.
- Verify `ATH_SENSOR_REQUIRE_HOST_ENDPOINTS` and the host-reachable Redpanda
  bootstrap address.
- Inspect the sensor local backlog before restarting or deleting anything.

### Octopus health fails

- Verify the rendered PgBouncer host, port, database, account and explicit
  `POSTGRES_SSL_MODE=verify-full`, listener CA path, and
  `POSTGRES_SSL_SERVER_NAME=postgres-pgbouncer` settings.
- Confirm the canonical manifest and versioned Kafka consumer-group settings.
- Do not fall back to PostgreSQL.

### MinIO cannot start or the raw archive stalls

- Check the pod is not in `ImagePullBackOff`. Upstream MinIO CE no longer
  publishes container images; the archive is served from the internal registry
  only. See [local-registry-workflow.md](local-registry-workflow.md).
- Republish with `make mirror-minio` and confirm the digest it prints matches the
  pin in `cyber-stack/base/minio/statefulset.yaml` and both data-plane overlays.
- Confirm `ssl-proxy-minio-0` reaches `1/1` and that the `ssl-proxy-minio-api`
  Service is the only ingress on TCP 9000.
- Expect `event-retention` to leave backoff. While the archive is unavailable the
  Octopus coordinator stays unready and logs `minio dependency temporarily
  unavailable during provision_bucket`.
- Nothing is lost while stalled: `PayloadArchiver` refuses to delete PostgreSQL
  rows before a successful archive, so rows accumulate. Confirm the retention
  backlog after recovery, and treat the outage as a retention-compliance window.

### Search readiness fails

- Validate the discrete PostgreSQL host/port/user/password settings and manifest hash.
- Confirm the Search account grants and platform-provided Secret keys.
- Check whether the embedding backend is required for the selected mode.
- Inspect the rendered app-stack Kustomization for worker configuration.

### Missing traces

- Verify the Atheros Search process started without an OTLP trace-provider
  configuration error and has the expected `OTEL_EXPORTER_OTLP_*` variables.
- Check collector receiver/exporter health and Jaeger availability.
- Confirm the HTTP or gRPC request crossed an instrumented service boundary;
  exporter construction alone does not prove end-to-end trace delivery.

### Jaeger remains Progressing after a restart

- Check the Jaeger admin health endpoint and current/previous container logs.
- If startup stops after `Badger storage configuration` while CPU remains busy,
  inspect `/debug/vars`. A steadily increasing `badger_iterator_num_user`
  indicates the duplicate service-cache preload defect fixed by Jaeger 1.76.0.
- Confirm the rendered image matches the repository's pinned 1.76.0 digest. Do
  not extend the startup probe or production-gate timeout to accommodate the
  defective preload; it starts over whenever the startup probe kills the pod.
- Preserve the Badger PVC during recovery. Jaeger v1 is end-of-life, so migrate
  to Jaeger v2 as a reviewed configuration and data-compatibility change rather
  than replacing the v1 image tag in place.

## Rollback and recovery

Revert the Git commit that introduced the bad desired state and let Argo CD
reconcile the previous digests/configuration. Do not perform a controller-local
rollback that leaves Git stale.

Do not delete PostgreSQL schemas, consumer evidence, outboxes or sensor backlogs
during diagnosis. Stop producers or consumers only through a reviewed Git
change at a documented boundary. Any consumer offset reset requires an explicit
duplicate-delivery review and must preserve PostgreSQL ingestion evidence.

For key rotation, use the staged rotator flow in the
[WireGuard key rotator README](../apps/wg-key-rotator/README.md); do not replace
active keys without a candidate health and handshake window.

### Locked-topic partition expansion

The locked sync topics are configured for 24 partitions. An upgrade may add
partitions; existing consumer groups discover new partitions from the broker.

1. Merge the topic manifest change and verify the expected partition count
   after Argo CD reports healthy.
2. Confirm the active consumer groups rebalance and assign every new partition.
3. Confirm new partitions start at their earliest retained offset and PostgreSQL
   ingestion evidence advances with Kafka commits.
4. Watch lag per partition with `rpk group describe`.

Do not decrease a manifest partition count; Kafka partitions cannot be removed
in place.

### Redpanda retained chart data-path migration

New installations using
`helm/ssl-proxy/charts/redpanda/templates/statefulset.yaml` mount the data volume
at Redpanda's default `/var/lib/redpanda/data` path. An older installation may
instead have mounted its volume at `/data`, leaving live broker data in the
container filesystem. Applying the new mount to such a pod without migration
can make the replacement broker initialize from an empty volume.

Before promoting this change to an existing cluster, choose and record one of
these paths:

1. For a disposable cluster, approve a recreate through the reviewed desired
   state and explicitly accept loss of the old broker data.
2. For retained data, quiesce producers and consumers through Git, take a
   verified broker backup, and have the storage operator copy the old broker
   contents into the persistent volume so that they appear at
   `/var/lib/redpanda/data`, preserving ownership and permissions. Apply the
   reviewed path change only after the copy and backup are verified.

After reconciliation, confirm the broker recognizes the existing cluster and
topics before re-enabling producers or consumers. If the old data cannot be
copied or restored, stop the rollout; do not accept an apparently healthy but
empty broker as a successful migration.
