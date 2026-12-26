{{/* What may run now. An operation of the platform is only there while Deploy Platform Dev uses it. */}}
{{- define "operations" -}}
{{- $platform := dict }}
{{- if .Values.withPlatformOperations }}
{{- $platform = .Values.platformOperations }}
{{- end }}
{{- merge (dict) .Values.operations $platform | toJson }}
{{- end }}
{{- define "env" -}}
{{- $azure := dict
  "AZURE_AUTHORITY_HOST" "https://login.microsoftonline.com/"
  "AZURE_CLIENT_ID" .Values.clientId
  "AZURE_FEDERATED_TOKEN_FILE" "/var/run/secrets/azure/token"
  "AZURE_TENANT_ID" .Values.tenantId
-}}
{{- range $name, $value := merge $azure .Values.env }}
- name: {{ $name }}
  value: {{ $value | quote }}
{{- end }}
{{- end }}
