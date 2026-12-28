#!/usr/bin/env bash
# Install only pre-existing files into the explicit Kubernetes context and namespace.
set -euo pipefail
umask 077
if [ "$#" -ne 4 ] || [ -z "$1" ] || [ -z "$2" ]; then
  echo 'Usage: bash deploy/kubernetes-secrets.sh CONTEXT NAMESPACE TLS_CERT TLS_PRIVATE_KEY' >&2
  exit 2
fi
context=$1
namespace=$2
certificate=$3
key=$4
base=$(cd "$(dirname "$0")" && pwd)
runtime="$base/secrets"
for file in "$certificate" "$key" "$base/users" "$runtime/tenants.json" "$runtime/app" "$runtime/owner"; do
  if [ ! -s "$file" ]; then echo "Missing or empty file $file" >&2; exit 1; fi
done
if [ ! -e "$runtime/metrics" ]; then
  openssl rand -hex 32 >"$runtime/metrics"
fi
if [ "$(wc -c <"$runtime/metrics")" -lt 32 ]; then echo 'Provide a metrics token of at least 32 characters' >&2; exit 1; fi
roster=$(mktemp)
trap 'rm -f "$roster"' EXIT
awk '$1 ~ /^[a-z][a-z0-9_-]*$/ && length($1) <= 32 && NF == 2 {print $1}' "$base/users" > "$roster"
if [ ! -s "$roster" ]; then echo 'No valid gateway accounts' >&2; exit 1; fi
kubectl_args=(--context "$context" --namespace "$namespace")
install_secret() {
  kubectl "${kubectl_args[@]}" create secret "$@" --dry-run=client -o yaml |
    kubectl "${kubectl_args[@]}" apply --server-side --field-manager=tracelens-bootstrap -f -
}
install_secret tls tracelens-tls --cert="$certificate" --key="$key"
install_secret generic tracelens-users --from-file=users="$base/users" --from-file=active="$roster"
install_secret generic tracelens-tenants --from-file=tenants.json="$runtime/tenants.json"
install_secret generic tracelens-owner --from-file=password="$runtime/owner"
install_secret generic tracelens-db --from-file=password="$runtime/app"
install_secret generic tracelens-monitoring --from-file=token="$runtime/metrics"
