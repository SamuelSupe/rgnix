{{/*
Shared Gateway API + rgnix CRD RBAC rules (used in ClusterRole, watchNamespaces Role, and leader Role).
*/}}
{{- define "rgnix.gatewayRbacRules" -}}
- apiGroups: [gateway.networking.k8s.io]
  resources: [gateways, httproutes, grpcroutes, tlsroutes, tcproutes, referencegrants, backendtlspolicies]
  verbs: [get, list, watch]
- apiGroups: [gateway.networking.k8s.io]
  resources: [gateways/status, httproutes/status, grpcroutes/status, tlsroutes/status, tcproutes/status, backendtlspolicies/status]
  verbs: [get, patch]
- apiGroups: [rgnix.io]
  resources: [routepolicies, securitypolicies]
  verbs: [get, list, watch]
- apiGroups: [rgnix.io]
  resources: [routepolicies/status, securitypolicies/status]
  verbs: [get, patch]
- apiGroups: [gateway.networking.k8s.io]
  resources: [httproutes, grpcroutes]
  verbs: [patch]
{{- end -}}

{{/*
Minimal RBAC rules for multi-Gateway auto-provisioning operator mode.
Strictly scoped to Gateway/GatewayProxyConfig reconciliation and Deployment/Service/PDB/HPA provisioning (no Secrets/ConfigMaps/Routes).
*/}}
{{- define "rgnix.operatorRbacRules" -}}
- apiGroups: [gateway.networking.k8s.io]
  resources: [gateways]
  verbs: [get, list, watch]
- apiGroups: [gateway.networking.k8s.io]
  resources: [gateways/status]
  verbs: [get, patch]
- apiGroups: [rgnix.io]
  resources: [gatewayproxyconfigs]
  verbs: [get, list, watch]
- apiGroups: [apps]
  resources: [deployments]
  verbs: [get, list, watch, create, update, patch, delete]
- apiGroups: [""]
  resources: [services]
  verbs: [get, list, watch, create, update, patch, delete]
- apiGroups: [policy]
  resources: [poddisruptionbudgets]
  verbs: [get, list, watch, create, update, patch, delete]
- apiGroups: [autoscaling]
  resources: [horizontalpodautoscalers]
  verbs: [get, list, watch, create, update, patch, delete]
{{- end -}}

{{/*
Shared namespace-scoped Gateway data-plane RBAC rules (no Ingresses, no Deployments).
*/}}
{{- define "rgnix.gatewayDataRbacRules" -}}
- apiGroups: [""]
  resources: [services, secrets, configmaps]
  verbs: [get, list, watch]
- apiGroups: [discovery.k8s.io]
  resources: [endpointslices]
  verbs: [get, list, watch]
- apiGroups: [""]
  resources: [events]
  verbs: [create]
{{- end -}}

{{/*
Namespace-scoped Gateway data-plane RBAC rules excluding Secrets (when Secrets are
split into a dedicated named-resource Role via rbac.allowedSecretNames).
*/}}
{{- define "rgnix.gatewayDataRbacRulesNoSecrets" -}}
- apiGroups: [""]
  resources: [services, configmaps]
  verbs: [get, list, watch]
- apiGroups: [discovery.k8s.io]
  resources: [endpointslices]
  verbs: [get, list, watch]
- apiGroups: [""]
  resources: [events]
  verbs: [create]
{{- end -}}

{{/*
Shared namespace-scoped data-plane RBAC rules for Ingress mode (used in ClusterRole and watchNamespaces Role).
*/}}
{{- define "rgnix.namespaceDataRbacRules" -}}
- apiGroups: [networking.k8s.io]
  resources: [ingresses, ingresses/status]
  verbs: [get, list, watch, patch]
{{ include "rgnix.gatewayDataRbacRules" . }}
{{- end -}}

{{- define "rgnix.namespaceDataRbacRulesNoSecrets" -}}
- apiGroups: [networking.k8s.io]
  resources: [ingresses, ingresses/status]
  verbs: [get, list, watch, patch]
{{ include "rgnix.gatewayDataRbacRulesNoSecrets" . }}
{{- end -}}

{{/*
Bound HTTP/3 UDP port name for gateway.extraPorts to <= 15 chars (IANA_SVC_NAME limit),
falling back to unique `q-<port>` when `<name>-udp` exceeds 15 chars to prevent name collisions.
*/}}
{{- define "rgnix.udpPortName" -}}
{{- $candidate := printf "%s-udp" .name -}}
{{- if le (len $candidate) 15 -}}
{{- $candidate -}}
{{- else -}}
{{- printf "q-%v" .port -}}
{{- end -}}
{{- end -}}
