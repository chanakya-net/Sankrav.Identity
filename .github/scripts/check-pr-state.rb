# Offline regression check. Azure federation and GitHub environment restrictions
# remain the enforcement boundary. No cloud tokens are requested here.
require "yaml"

def check_job(path, job)
  grants = job["permissions"]
  if grants == "write-all" || (grants.is_a?(Hash) && grants["id-token"] == "write")
    abort "#{path}: PR validation must not mint OIDC tokens"
  end
  abort "#{path}: keep deployment environments out of PR jobs" if job["environment"]
  abort "#{path}: do not inherit secrets in PR jobs" if job["secrets"] == "inherit"
  if job["uses"] && !job["uses"].start_with?("./.github/workflows/")
    abort "#{path}: PR jobs may only call locally checked reusable workflows"
  end
  # Scan parsed strings, not Hash#inspect which escapes embedded newlines.
  values = [job]
  seen = {}.compare_by_identity
  until values.empty?
    value = values.pop
    next if seen[value]
    seen[value] = true
    if value.is_a?(Hash)
      values.concat(value.keys).concat(value.values)
    elsif value.is_a?(Array)
      values.concat(value)
    elsif value.to_s.match?(/azure\/login@|secrets[.\[ "'\s]+(?:ARM_|AZURE_|TF_|TFSTATE)|toJSON\s*\(\s*secrets\s*\)|\b(?:ARM_ACCESS_KEY|ARM_CLIENT_SECRET|ARM_SAS_TOKEN|AZURE_STORAGE_(?:KEY|SAS_TOKEN|CONNECTION_STRING))\b|\.(?:tfstate|tfplan)\b/i)
      abort "#{path}: PR validation must not access Azure credentials, plans or state"
    end
  end
  Array(job["steps"]).each do |step|
    script = step.fetch("run", "").gsub(/\\\r?\n/, "")
    if script.match?(/\baz\s+(?:login|storage\s+blob)\b/i)
      abort "#{path}: PR validation must not sign in to Azure or access blob storage"
    end
    script.split(/[;&|\n]/).each do |line|
      next unless line.match?(/\b(?:tofu|terraform)\s+(?:-chdir=\S+\s+)?(?:plan|apply|show|state|init|output|destroy|refresh|import|workspace)\b/)
      next if line.match?(/\binit\s+[^;&|]*-backend=false(?:\s|$)/)
      abort "#{path}: use offline validation with init -backend=false"
    end
    next unless step["uses"].to_s.downcase.start_with?("actions/download-artifact@")
    inputs = step.fetch("with", {})
    selection = inputs["name"] || inputs["pattern"]
    if !selection || selection.match?(/state|plan/i) || inputs["run-id"]
      abort "#{path}: do not download state, plans or unrelated runs in PR jobs"
    end
  end
end

Dir.chdir(File.expand_path("../..", __dir__)) do
  Dir.glob(".github/workflows/*.{yaml,yml}").each do |path|
    workflow = YAML.safe_load(File.read(path), aliases: true)
    # YAML 1.1 parsers treat an unquoted 'on' as true.
    triggers = workflow.fetch("on") { workflow.fetch(true) }
    events = triggers.is_a?(Hash) ? triggers.keys : Array(triggers)
    next if (events & %w[pull_request pull_request_target workflow_call workflow_run]).empty?
    check_job(path, workflow.slice("permissions", "env"))
    workflow.fetch("jobs").each { |name, job| check_job("#{path} / #{name}", job) }
  end

  Dir.glob("{infra/azure,.tofu}/**/*.{tf,tofu,tf.json,tofu.json}").each do |path|
    next if path.include?("/.terraform/")
    abort "#{path}: remove PR federation from infrastructure" if File.read(path).match?(/\bpull_request\b/)
  end
end
