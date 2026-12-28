{{- define "tl.name" -}}
{{- printf "tl-%s" .Release.Name | trunc 27 | trimSuffix "-" -}}
{{- end -}}

{{- define "tl.match" -}}
app.kubernetes.io/name: tracelens
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}

{{- define "tl.labels" -}}
{{ include "tl.match" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
helm.sh/chart: "tracelens-{{ .Chart.Version }}"
{{- end -}}

{{- define "tl.image" -}}
{{ printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) | quote }}
{{- end -}}

{{- define "tl.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: ["ALL"]
{{- end -}}

{{- define "tl.podSecurity" -}}
automountServiceAccountToken: false
securityContext:
  runAsNonRoot: true
  runAsUser: 10001
  runAsGroup: 10001
  fsGroup: 10001
  seccompProfile:
    type: RuntimeDefault
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{- define "tl.dbEnv" -}}
- name: TEAM_DB_HOST
  value: {{ required "database.host is required" .Values.database.host | quote }}
- name: TEAM_DB_PORT
  value: {{ .Values.database.port | quote }}
- name: TEAM_DB_NAME
  value: {{ .Values.database.name | quote }}
- name: TEAM_DB_SSLMODE
  value: {{ .Values.database.sslmode | quote }}
- name: TEAM_DB_PASSWORD_FILE
  value: /run/runtime/password
{{- if .Values.database.caSecret }}
- name: PGSSLROOTCERT
  value: /run/dbca/ca.crt
{{- end }}
{{- end -}}

{{- define "tl.dbMounts" -}}
- {name: runtime, mountPath: /run/runtime, readOnly: true}
{{- if .Values.database.caSecret }}
- {name: dbca, mountPath: /run/dbca, readOnly: true}
{{- end }}
{{- end -}}

{{- define "tl.dbVolumes" -}}
- name: runtime
  secret:
    secretName: {{ .Values.database.runtimeSecret | quote }}
    defaultMode: 0440
    items:
      - {key: password, path: password}
{{- if .Values.database.caSecret }}
- name: dbca
  secret:
    secretName: {{ .Values.database.caSecret | quote }}
    items:
      - {key: ca.crt, path: ca.crt}
{{- end }}
{{- end -}}

{{- define "tl.validate" -}}
{{- if gt (len .Release.Name) 24 }}{{ fail "Use a release name of up to 24 characters for unique node names" }}{{ end }}
{{- if not (regexMatch "^[a-z0-9][a-z0-9.-]*$" .Values.site.host) }}{{ fail "site.host must be a DNS name without scheme or port" }}{{ end }}
{{- if not (regexMatch "^[a-z][a-z0-9_-]{0,31}(,[a-z][a-z0-9_-]{0,31})*$" .Values.site.platformAdmins) }}{{ fail "site.platformAdmins must list dedicated platform accounts" }}{{ end }}
{{- if not (has .Values.auth.mode (list "local" "hybrid" "oidc")) }}{{ fail "Invalid auth.mode" }}{{ end }}
{{- if and (ne .Values.auth.mode "local") (or (empty .Values.auth.oidc.clientId) (not (hasPrefix "https://" .Values.auth.oidc.issuer))) }}{{ fail "OIDC needs an HTTPS issuer and clientId" }}{{ end }}
{{- if and (not .Values.monitoring.enabled) (or .Values.monitoring.serviceMonitor .Values.monitoring.prometheusRule .Values.monitoring.dashboardConfigMap) }}{{ fail "Enable monitoring before adding monitoring resources" }}{{ end }}
{{- if lt (int .Values.terminationGracePeriodSeconds) 20 }}{{ fail "Provide at least 20 seconds for graceful shutdown" }}{{ end }}
{{- if eq .Values.database.runtimeSecret .Values.database.ownerSecret }}{{ fail "The database owner and runtime secrets must be separate" }}{{ end }}
{{- range $role := list "web" "worker" }}
{{- $cfg := index $.Values $role }}
{{- if lt (int $cfg.replicas) 1 }}{{ fail "At least one replica per role is required" }}{{ end }}
{{- if and $cfg.autoscaling.enabled (or (lt (int $cfg.autoscaling.minReplicas) 1) (gt (int $cfg.autoscaling.minReplicas) (int $cfg.autoscaling.maxReplicas)) (empty $cfg.resources.requests.cpu)) }}{{ fail "Invalid autoscaling range or missing CPU request" }}{{ end }}
{{- end }}
{{- end -}}
