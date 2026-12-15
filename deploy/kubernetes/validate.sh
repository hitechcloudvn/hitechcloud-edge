#!/bin/sh
# Static checks of the Kubernetes packaging: helm lint + helm template and kustomize build, validated with
# kubeconform against the Kubernetes OpenAPI schemas (CRDs such as ServiceMonitor: datreeio CRDs-catalog).
# Needs helm, kustomize and kubeconform in PATH (or HELM / KUSTOMIZE / KUBECONFORM).
# Usage: deploy/kubernetes/validate.sh            (from anywhere in the repository)
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
HELM=${HELM:-helm}
KUSTOMIZE=${KUSTOMIZE:-kustomize}
KUBECONFORM=${KUBECONFORM:-kubeconform}
KUBE_VERSION=${KUBE_VERSION:-1.31.0}
CHART="$ROOT/charts/hitechcloud-edge"
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT

conform() {
  "$KUBECONFORM" -strict -summary -ignore-missing-schemas -kubernetes-version "$KUBE_VERSION" \
    -schema-location default \
    -schema-location 'https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json' \
    "$@"
}

echo "== helm lint"
"$HELM" lint --strict "$CHART"
for v in "$CHART"/ci/*.yaml; do
  "$HELM" lint --strict "$CHART" -f "$v"
done

for v in "$CHART"/ci/*.yaml; do
  name=$(basename "$v" .yaml)
  echo "== helm template ($name) | kubeconform"
  "$HELM" template edge "$CHART" -f "$v" --namespace edge --kube-version "$KUBE_VERSION" >"$OUT/helm-$name.yaml"
  conform "$OUT/helm-$name.yaml"
done

# the preStop sleep hook is dropped below Kubernetes 1.30 (oldest supported: 1.25)
echo "== helm template (Kubernetes 1.29) | kubeconform"
"$HELM" template edge "$CHART" --namespace edge --kube-version 1.29.0 --set terminationGracePeriodSeconds=45 >"$OUT/helm-k129.yaml"
if grep -q 'preStop' "$OUT/helm-k129.yaml"; then
  echo "preStop sleep rendered for Kubernetes 1.29" >&2
  exit 1
fi
KUBE_VERSION=1.29.0 conform "$OUT/helm-k129.yaml"

for dir in "$ROOT"/deploy/kubernetes/base "$ROOT"/deploy/kubernetes/overlays/* "$ROOT"/deploy/kubernetes/examples/*; do
  [ -f "$dir/kustomization.yaml" ] || continue
  name=${dir#"$ROOT"/deploy/kubernetes/}
  echo "== kustomize build $name | kubeconform"
  "$KUSTOMIZE" build "$dir" >"$OUT/kustomize.yaml"
  conform "$OUT/kustomize.yaml"
done
echo "all Kubernetes manifests are valid"
