#!/bin/sh
set -eu

cd "$(dirname "$0")/.."

failures=0

require_file() {
  if [ ! -f "$1" ]; then
    printf '%s\n' "missing deployment artifact: $1" >&2
    failures=$((failures + 1))
  fi
}

require() {
  pattern=$1
  file=$2
  if ! grep -Fq -- "$pattern" "$file"; then
    printf '%s\n' "missing deployment control '$pattern' in $file" >&2
    failures=$((failures + 1))
  fi
}

for file in Dockerfile .dockerignore docker-compose.production.yml \
  deploy/kubernetes/bowline.yaml deploy/kubernetes/README.md scripts/docker-smoke.sh; do
  require_file "$file"
done

if [ "$failures" -ne 0 ]; then
  exit 1
fi

require 'USER 65532:65532' Dockerfile
require '@sha256:' Dockerfile
require 'HEALTHCHECK' Dockerfile
require 'org.opencontainers.image.source' Dockerfile
require 'read_only: true' docker-compose.production.yml
require 'cap_drop:' docker-compose.production.yml
require 'no-new-privileges:true' docker-compose.production.yml
require 'replicas: 1' docker-compose.production.yml
require ':ro' docker-compose.production.yml
require 'bowline-evidence:/config/ledger' docker-compose.production.yml
require 'replicas: 1' deploy/kubernetes/bowline.yaml
require 'runAsNonRoot: true' deploy/kubernetes/bowline.yaml
require 'runAsUser: 65532' deploy/kubernetes/bowline.yaml
require 'readOnlyRootFilesystem: true' deploy/kubernetes/bowline.yaml
require 'allowPrivilegeEscalation: false' deploy/kubernetes/bowline.yaml
require 'seccompProfile:' deploy/kubernetes/bowline.yaml
require 'type: RuntimeDefault' deploy/kubernetes/bowline.yaml
require 'drop:' deploy/kubernetes/bowline.yaml
require 'readOnly: true' deploy/kubernetes/bowline.yaml
require 'readinessProbe:' deploy/kubernetes/bowline.yaml
require 'livenessProbe:' deploy/kubernetes/bowline.yaml
require 'resources:' deploy/kubernetes/bowline.yaml
require 'persistentVolumeClaim:' deploy/kubernetes/bowline.yaml

for deployment in bowline.example.yaml docker-compose.production.yml deploy/kubernetes/bowline.yaml; do
  if grep -Eq '^[[:space:]]*enforcement:' "$deployment"; then
    printf '%s\n' "shipped deployment must remain observe-by-default without enforcement: $deployment" >&2
    failures=$((failures + 1))
  fi
done

replicas=$(grep -Ec '^[[:space:]]*replicas:[[:space:]]*1[[:space:]]*$' deploy/kubernetes/bowline.yaml)
if [ "$replicas" -ne 1 ]; then
  printf '%s\n' "Kubernetes manifest must declare exactly one replicas: 1" >&2
  exit 1
fi

[ "$failures" -eq 0 ] || exit 1

if command -v docker >/dev/null 2>&1; then
  docker compose -f docker-compose.production.yml config --quiet
fi

chart=deploy/helm/bowline-ballast-fleet
check_fleet() {
  variant=$1
  shift
  helm lint "$chart" "$@"
  rendered=$(helm template fleet "$chart" --namespace audit-fleet "$@")
  printf '%s\n' "$rendered" | ruby -ryaml -e '
    docs = YAML.load_stream(STDIN.read).compact
    deployments = docs.select { |d| d["kind"] == "Deployment" }
    names = deployments.map { |d| d.dig("metadata", "name") }
    expected = %w[bowline-gateway ballast-primary]
    expected << "ballast-canary" if ARGV.first == "canary"
    abort "unexpected deployments: #{names}" unless names.sort == expected.sort
    mtls = ARGV.first != "server-tls"
    docs.select { |d| d["kind"] == "PodDisruptionBudget" }.each do |pdb|
      abort "unexpected disruption budget" unless pdb.dig("spec", "selector", "matchLabels", "app.kubernetes.io/name") == "ballast-pool" &&
        pdb.dig("metadata", "name") != "bowline-gateway"
    end
    deployments.each do |d|
      name = d.dig("metadata", "name")
      spec = d.fetch("spec")
      pod = spec.fetch("template").fetch("spec")
      abort "hostPath in #{name}" if pod.fetch("volumes").any? { |v| v.key?("hostPath") }
      abort "root pod #{name}" unless pod.dig("securityContext", "runAsNonRoot") == true
      abort "unsafe pod #{name}" unless pod["automountServiceAccountToken"] == false &&
        pod.dig("securityContext", "runAsUser") == 65532 &&
        pod.dig("securityContext", "seccompProfile", "type") == "RuntimeDefault"
      (pod.fetch("containers") + pod.fetch("initContainers", [])).each do |container|
        security = container.fetch("securityContext")
        abort "unsafe container in #{name}" unless security["privileged"] != true &&
          security["runAsNonRoot"] != false && security["readOnlyRootFilesystem"] == true &&
          security["allowPrivilegeEscalation"] == false && security.dig("capabilities", "drop") == ["ALL"]
      end
      unless name == "bowline-gateway"
        containers = pod.fetch("containers").map { |c| [c["name"], c] }.to_h
        ballast = containers.fetch("ballast")
        abort "invalid serve command" unless ballast["args"] == %w[serve --config /etc/ballast/ballast.toml]
        abort "missing probe port" unless ballast["ports"].include?({"name"=>"probe", "containerPort"=>9090})
        {"readinessProbe"=>"/readyz", "livenessProbe"=>"/healthz"}.each do |probe, path|
          abort "invalid #{probe}" unless ballast.dig(probe, "httpGet") == {"path"=>path, "port"=>"probe"}
        end
        backend = containers.fetch("inference-backend")
        abort "invalid backend" unless backend["args"].last(4) == %w[--host 127.0.0.1 --port 8000] &&
          backend["volumeMounts"].none? { |v| %w[source staged].include?(v["name"]) }
        init = pod.fetch("initContainers").first
        staged = pod["volumes"].find { |v| v["name"] == "staged" }
        abort "invalid secret staging" unless init["name"] == "stage-secrets" &&
          init["args"].first.include?("chmod 0600") && staged["emptyDir"] == {"medium"=>"Memory", "sizeLimit"=>"16Mi"} &&
          ballast["volumeMounts"].include?({"name"=>"staged", "mountPath"=>"/run/ballast", "readOnly"=>true})
        next
      end
      abort "gateway must have one writer" unless spec["replicas"] == 1 && spec.dig("strategy", "type") == "Recreate"
    end
    scaled = docs.select { |d| d["kind"] == "ScaledObject" }
    abort "unexpected autoscaling" unless scaled.size == (ARGV.first == "keda" ? 1 : 0)
    unless scaled.empty?
      spec = scaled.first["spec"]
      abort "unsafe scaling" unless spec.dig("advanced", "horizontalPodAutoscalerConfig", "behavior", "scaleDown", "stabilizationWindowSeconds") == 600 &&
        spec.dig("triggers", 0, "metadata", "query") == %q(sum(ballast_inflight_requests{namespace="audit-fleet"}))
    end
    policy = docs.find { |d| d["kind"] == "NetworkPolicy" && d.dig("metadata", "name") == "ballast-pool" }
    egress = policy.dig("spec", "egress")
    abort "unexpected pool egress" unless egress.length == (ARGV.first == "kms" ? 2 : 1)
    toml = docs.find { |d| d.dig("metadata", "name") == "ballast-runtime" }.dig("data", "ballast.toml")
    expected = %w[listen probe_listen tls_cert tls_key http2 backend upstream_loopback allow_loopback_upstream model_id weights_path
      oags_issuer_keys_file metrics_token_file max_concurrency tenant_max_concurrency tenant_rpm tenant_tpm
      upstream_cb_failures upstream_cb_cooldown_secs shutdown_drain_secs]
    expected << "client_ca_file" if mtls
    expected << "restriction_snapshot_file" if ARGV.first == "kms"
    settings = toml.lines.map { |line| line.strip.split(" = ", 2) }
    abort "invalid Ballast schema" unless settings.map(&:first).sort == expected.sort
    values = settings.to_h
    abort "invalid backend or metrics" unless values["upstream_loopback"] == %q("127.0.0.1:8000") &&
      values["metrics_token_file"] == %q("/run/ballast/metrics.token")
    config = docs.find { |d| d.dig("metadata", "name") == "bowline-runtime" }
    gateway = YAML.safe_load(config.fetch("data").fetch("bowline.yaml"))
    abort "invalid upstream TLS" unless gateway["upstream"] == "https://ballast-pool:8443" &&
      gateway["upstream_ca_file"] == "/tls/ca/ca.crt" &&
      gateway.key?("upstream_client_cert_file") == mtls && gateway.key?("upstream_client_key_file") == mtls
    abort "gateway must observe only" if gateway.key?("enforcement")
  ' "$variant"
}

check_fleet default
check_fleet canary --values "$chart/values-canary.yaml" --set canary.enabled=true
check_fleet keda --set keda.enabled=true

check_fleet server-tls --set gateway.upstreamTls.mtlsEnabled=false --set-json 'ballast.kms.cidrs=["192.0.2.11/32"]'
check_fleet kms --set ballast.kms.enabled=true --set-json 'ballast.kms.cidrs=["192.0.2.11/32"]' --set ballast.restrictions.configMapName=limits

reject_fleet() {
  reason=$1
  shift
  if error=$(helm template fleet "$chart" "$@" 2>&1); then
    echo "unsafe fleet settings accepted: $*" >&2
    exit 1
  fi
  printf '%s\n' "$error" | grep -Fq "$reason" || { echo "$error" >&2; exit 1; }
}

for peers in '[]' '[{}]' '[{"namespaceSelector":{}}]' \
  '[{"podSelector":{"matchLabels":{"app":"client"}}},{}]' \
  '[{"namespaceSelector":{},"podSelector":{"matchLabels":{"app":"client"}}}]' \
  '[{"namespaceSelector":{"matchExpressions":[{"key":"kubernetes.io/metadata.name","operator":"Exists"}]},"podSelector":{"matchLabels":{"app":"client"}}}]'; do
  reject_fleet gateway.ingress.allowedPeers --set-json "gateway.ingress.allowedPeers=$peers"
done
for cidr in 0.0.0.0/0 0.0.0.0/1 128.0.0.0/1 ::/0 ::/1 8000::/1; do
  reject_fleet gateway.ingress.allowedPeers --set-string "gateway.ingress.allowedPeers[0].ipBlock.cidr=$cidr"
  reject_fleet ballast.kms.cidrs --set ballast.kms.enabled=true --set-string "ballast.kms.cidrs[0]=$cidr"
done
reject_fleet tls.enabled --set tls.enabled=false
reject_fleet gateway.upstreamTls.clientSecretName --set-string gateway.upstreamTls.clientSecretName=
for replicas in 1 21; do
  reject_fleet keda.fallback.replicas --set keda.enabled=true --set "keda.fallback.replicas=$replicas"
done

printf '%s\n' 'deployment contract: PASS'
