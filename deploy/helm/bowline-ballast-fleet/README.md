# Bowline and Ballast reference fleet

Apache-2.0. Use one release per dedicated namespace. The default policy denies ingress
and egress for every pod in that namespace. Check that the cluster enforces NetworkPolicy
and that no other policy adds access. Limit who can create pods or set labels there.

```text
approved clients -> bowline-gateway:8080 -> ballast-pool:8443 -> vLLM on 127.0.0.1:8000
                         |                      |
                    one evidence PVC      primary + optional canary
                                                |
Prometheus -> ballast-pool-headless:9090 -> per-pod probes
```

Bowline observes requests. The chart omits enforcement. Startup never arms authority
automatically. Keep one gateway replica and the Recreate strategy. Gateway updates
interrupt service. There is no gateway PodDisruptionBudget (PDB). Each pod sets
`automountServiceAccountToken: false` and uses the `RuntimeDefault` seccompProfile.
Containers run as UID 65532 with a read-only root filesystem.

## Prepare the namespace

1. Pin all images by digest. Use a Bowline image with upstream TLS file support.
   Check that the Ballast image supports `serve --config /etc/ballast/ballast.toml`,
   the flat keys below, and the configured pre-stop command. Use a vLLM image
   that supports non-root operation with `HOME=/tmp`. Mount a preloaded model
   from the shared read-only PVC `ballast-weights`. Set `ballast.backend.modelId`
   to the served model name. Adjust CPU, memory, GPU limits and runtime class
   for that model. Both tracks use the same model and a separate backend per pod.
2. Supply a ReadWriteOnce PVC named `bowline-evidence` writable by group 65532.
   Allow space for retained segments and snapshots. Supply a ConfigMap named
   `bowline-static` with `default.yaml` and `feed.json`. Set `gateway.actualSupplyId`
   to the exact registry entry for the upstream. Run `bowline preflight` with the
   mounted configuration before accepting traffic.
3. Supply `ballast-ca` with only the public `ca.crt` bundle and TLS Secrets
   `ballast-server` and `bowline-client` with `tls.crt` and `tls.key`. The server
   certificate must cover `ballast-pool`. The gateway trusts only this bundle
   and ignores proxy environment variables. With default mTLS the bundle must
   validate both chains. Set `gateway.upstreamTls.clientSecretName` to select
   the client Secret. Setting `gateway.upstreamTls.mtlsEnabled=false` keeps
   server authentication and HTTPS. Protect the gateway HTTP listener with
   authenticated ingress and external TLS termination.
4. Supply `ballast-credentials` with `issuers.json` and `metrics.token`. The
   `stage-secrets` init container copies these files, the server certificate and
   key, and the optional client CA into a 16 MiB memory volume at `/run/ballast`.
   The copies are regular files with mode 0600. Restart pods after rotation.
   Only Ballast mounts the copies after initialization.
5. Set `gateway.ingress.allowedPeers` to specific clients. An empty namespace
   selector is invalid even with pod labels. An `Exists` expression requires
   an explicit namespace match. Ingress and KMS rules reject /0 and /1 prefixes.
   Check the DNS and Prometheus selectors and set `gateway.trustedProxyCidrs`
   for trusted forwarding proxies. Only the gateway and configured
   `ballast.networkPolicy.extraTlsIngressPeers` can reach the pool data port.
   To allow KMS egress on TCP 443, set `ballast.kms.enabled=true` and supply
   specific `ballast.kms.cidrs`. Inference traffic stays inside the pod.

## Ballast configuration

The flat TOML contains `listen`, `probe_listen`, `tls_cert`, `tls_key`, `http2`,
`backend`, `upstream_loopback`, `allow_loopback_upstream`, `model_id`, `weights_path`,
`oags_issuer_keys_file`, `metrics_token_file`, `max_concurrency`, `tenant_max_concurrency`,
`tenant_rpm`, `tenant_tpm`, `upstream_cb_failures`, `upstream_cb_cooldown_secs` and
`shutdown_drain_secs`. Mutual TLS adds `client_ca_file`. Setting
`ballast.restrictions.configMapName` adds `restriction_snapshot_file` and requires the
ConfigMap key `restrictions.json`. These keys match `ballast serve --config` (`v1.2+`).

For local `k3s` or `kind` smoke tests, create the two prerequisite PVCs (`ballast-weights`
and `bowline-evidence`) in the release namespace before `helm install` so pods schedule
immediately under `PodSecurity: restricted`.

Kubernetes uses HTTP GET (`httpGet`) on port 9090 for readiness at `/readyz`
and liveness at `/healthz`. Verify that the pod stays unready until the model
can serve traffic. Verify that the TLS port rejects clients without a trusted
certificate when mTLS is enabled.

## Render and verify

From the chart directory, use Helm with support for `--set-json`. The repository
deployment check also uses Ruby with its YAML library.

```sh
helm lint .
helm template fleet . -f values-canary.yaml
helm template fleet . --set keda.enabled=true
helm template fleet . -f reviewed-values.yaml | kubectl apply --dry-run=server -f -
```

The canary example sets nine primary replicas and one canary. The Service selects
both tracks. The ratio sets the share of ready endpoints. Connection reuse, including
HTTP/2, can change the request share. Keep scaling off for a fixed replica ratio.

Install KEDA and configure Prometheus discovery before enabling scaling. Scrape
`/metrics` on port 9090 with the bearer token from `metrics.token`. Protect this
HTTP scrape path and attach the pod namespace as the `namespace` label. The query
sums `ballast_inflight_requests` for both tracks in the release namespace.
KEDA scales only the primary deployment. The per-replica threshold is the floor of
maximum concurrency times target utilization. The defaults give 48. Scale-down
stabilization lasts 600 seconds. Keep fallback replicas within the configured
minimum and maximum. Verify fallback during a controlled metrics outage.
