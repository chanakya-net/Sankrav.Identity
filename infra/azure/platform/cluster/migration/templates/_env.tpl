{{- define "command" -}}
{{- /* The network rules let a new pod through only after about 0.2 seconds. A script that is faster cannot find any address. */ -}}
{{- concat (list "/bin/sh" "-c" "sleep 2 && exec \"$@\"" "sh") .Values.command | toJson }}
{{- end }}
{{- define "args" -}}
{{- get .Values.operations .Values.operation | required "This product has no such operation" | toJson }}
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
