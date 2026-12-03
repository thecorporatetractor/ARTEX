{{/* Chart name, truncated to fit Kubernetes name limits. */}}
{{- define "artex.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Release-scoped base name for every object. */}}
{{- define "artex.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 40 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 40 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "artex.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
app.kubernetes.io/name: {{ include "artex.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/* Selector labels for one component: include "artex.selector" (list . "panel") */}}
{{- define "artex.selector" -}}
{{- $root := index . 0 -}}
app.kubernetes.io/name: {{ include "artex.name" $root }}
app.kubernetes.io/instance: {{ $root.Release.Name }}
app.kubernetes.io/component: {{ index . 1 }}
{{- end -}}

{{- define "artex.secretName" -}}
{{- default (printf "%s-secrets" (include "artex.fullname" .)) .Values.secrets.existingSecret -}}
{{- end -}}

{{- define "artex.dataClaim" -}}
{{- default (printf "%s-data" (include "artex.fullname" .)) .Values.persistence.data.existingClaim -}}
{{- end -}}

{{- define "artex.sandboxClaim" -}}
{{- default (printf "%s-sandbox" (include "artex.fullname" .)) .Values.persistence.sandbox.existingClaim -}}
{{- end -}}

{{- define "artex.keysClaim" -}}
{{- default (printf "%s-keys" (include "artex.fullname" .)) .Values.persistence.keys.existingClaim -}}
{{- end -}}

{{/* Namespace task pods run in: sandbox.taskNamespace.name or the release namespace. */}}
{{- define "artex.taskNamespace" -}}
{{- default .Release.Namespace .Values.sandbox.taskNamespace.name -}}
{{- end -}}

{{/* Claim task pods mount, in the task namespace. */}}
{{- define "artex.taskDataClaim" -}}
{{- if .Values.sandbox.taskNamespace.name -}}
{{- default (printf "%s-task-data" (include "artex.fullname" .)) .Values.sandbox.taskNamespace.data.existingClaim -}}
{{- else -}}
{{- include "artex.sandboxClaim" . -}}
{{- end -}}
{{- end -}}

{{- define "artex.runnerURL" -}}
{{- printf "http://%s-runner:%d" (include "artex.fullname" .) (int .Values.runner.port) -}}
{{- end -}}

{{/* Image reference: include "artex.image" (list . .Values.images.artex). The tag
     falls back to images.tag, then to the chart's appVersion; a digest pins it. */}}
{{- define "artex.image" -}}
{{- $root := index . 0 -}}
{{- $img := index . 1 -}}
{{- $tag := $img.tag | default $root.Values.images.tag | default $root.Chart.AppVersion -}}
{{- if $img.digest -}}
{{- printf "%s@%s" $img.repository $img.digest -}}
{{- else -}}
{{- printf "%s:%s" $img.repository $tag -}}
{{- end -}}
{{- end -}}

{{/* Sandbox image reference (runner, worker, proxy): no appVersion fallback. */}}
{{- define "artex.sandboxImage" -}}
{{- $root := index . 0 -}}
{{- $img := index . 1 -}}
{{- $tag := $img.tag | default $root.Values.images.tag -}}
{{- if $img.digest -}}
{{- printf "%s@%s" $img.repository $img.digest -}}
{{- else -}}
{{- $msg := printf "%s needs a tag or digest from the first ARTEX release with the Kubernetes sandbox backend (set images.tag); older runner images crash-loop" $img.repository -}}
{{- printf "%s:%s" $img.repository (required $msg $tag) -}}
{{- end -}}
{{- end -}}

{{- define "artex.pgHost" -}}
{{- if .Values.postgres.enabled -}}
{{- printf "%s-postgres" (include "artex.fullname" .) -}}
{{- else -}}
{{- required "postgres.external.host is required when postgres.enabled=false" .Values.postgres.external.host -}}
{{- end -}}
{{- end -}}

{{/* True when the sandbox volume is ReadWriteOnce and all mounting pods must share a node. */}}
{{- define "artex.pinToNode" -}}
{{- if eq .Values.persistence.sandbox.accessMode "ReadWriteOnce" -}}true{{- end -}}
{{- end -}}

{{/* True when the runner's admission policies are rendered. Without the API the
     chart refuses to render (the runner may create pods) unless
     sandbox.admissionPolicy.unsafeDisable is set. */}}
{{- define "artex.admissionPolicy" -}}
{{- if and (eq .Values.sandbox.mode "required") (not .Values.sandbox.admissionPolicy.unsafeDisable) -}}
{{- if .Capabilities.APIVersions.Has "admissionregistration.k8s.io/v1/ValidatingAdmissionPolicy" -}}true
{{- else -}}
{{- $_ := required "the cluster does not serve admissionregistration.k8s.io/v1 ValidatingAdmissionPolicy (Kubernetes 1.31+ needed; with helm template pass --api-versions admissionregistration.k8s.io/v1/ValidatingAdmissionPolicy). Without it the runner's service account could create any pod: set sandbox.admissionPolicy.unsafeDisable=true only to accept that" "" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* The runner's never-reachable ranges: sandbox.clusterCIDRs plus the API server
     addresses (on managed clusters often outside the node range). */}}
{{- define "artex.clusterCIDRs" -}}
{{- $c := .Values.sandbox.clusterCIDRs | default list -}}
{{- $a := .Values.networkPolicy.apiServerCIDRs | default list -}}
{{- if and $a (not $c) -}}
{{- fail "networkPolicy.apiServerCIDRs also go into the runner's cluster ranges: set sandbox.clusterCIDRs (pod, service and node CIDRs) too" -}}
{{- end -}}
{{- join "," (uniq (concat $c $a)) -}}
{{- end -}}

{{/* A list of strings as a CEL list literal. */}}
{{- define "artex.celList" -}}
{{- if . -}}['{{ join "', '" . }}']{{- else -}}[]{{- end -}}
{{- end -}}

{{/* A string map as a CEL map literal. */}}
{{- define "artex.celMap" -}}
{{- $l := list -}}
{{- range $k, $v := . -}}{{- $l = append $l (printf "'%s': '%s'" $k $v) -}}{{- end -}}
{{ "{" }}{{ join ", " $l }}{{ "}" }}
{{- end -}}

{{/* NetworkPolicy egress rule to the cluster DNS pods. */}}
{{- define "artex.dnsEgress" -}}
- to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: {{ .Values.sandbox.dns.namespace }}
      podSelector:
        matchLabels:
          {{- toYaml .Values.sandbox.dns.podLabels | nindent 10 }}
  ports:
    - protocol: UDP
      port: 53
    - protocol: TCP
      port: 53
{{- end -}}

{{- define "artex.pullSecrets" -}}
{{- with .Values.images.pullSecrets }}
imagePullSecrets:
{{- range . }}
  - name: {{ . }}
{{- end }}
{{- end }}
{{- end -}}
