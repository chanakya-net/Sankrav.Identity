"""Check .NET runtime configuration inside the published images without starting application services."""
import json
from pathlib import Path
import subprocess
import tempfile


def probe(service, memory, cpu, env):
    image = subprocess.check_output(["docker", "compose", "images", "-q", "identity-" + service], text=True).strip()
    config = "/app/Sankrav.Identity." + service.title() + ".runtimeconfig.json"
    command = ["docker", "run", "--rm", "--network", "none", "--memory", memory, "--cpus", str(cpu),
               "--entrypoint", "dotnet", "-v", f"{build}:/probe:ro"]
    for key, value in env.items():
        command.extend(["-e", key + "=" + value])
    command.extend([image, "exec", "--runtimeconfig", config, "/probe/Probe.dll"])
    output = subprocess.check_output(command, text=True)
    result = json.loads(output)
    print(service, memory, cpu, result)
    if result["processors"] != cpu:
        raise RuntimeError(f"Expected {cpu} effective processors for {service}, got {result['processors']}")
    return result


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    root.chmod(0o755)
    build = root / "bin/Release/net11.0"
    (root / "Probe.csproj").write_text("""<Project Sdk="Microsoft.NET.Sdk">
<PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net11.0</TargetFramework></PropertyGroup>
</Project>""")
    (root / "Program.cs").write_text("""using System;
Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(new {
    server = System.Runtime.GCSettings.IsServerGC,
    processors = Environment.ProcessorCount,
    heapBytes = GC.GetGCMemoryInfo().TotalAvailableMemoryBytes,
    fixedHeap = Environment.GetEnvironmentVariable("DOTNET_GCHeapHardLimit"),
    percent = Environment.GetEnvironmentVariable("DOTNET_GCHeapHardLimitPercent"),
    serverOverride = Environment.GetEnvironmentVariable("DOTNET_gcServer")
}));""")
    subprocess.run(["dotnet", "build", str(root / "Probe.csproj"), "-c", "Release", "--nologo", "-v", "quiet"], check=True)
    for service, cpu, mib, local_heap in [("host", 2, 4096, 64), ("worker", 1, 2048, 32)]:
        defaults = probe(service, "512m", cpu, {})
        if any(defaults[k] is not None for k in ("serverOverride", "fixedHeap", "percent")):
            raise RuntimeError(f"Baked GC override in {service} image")
        if defaults["server"] or abs(defaults["heapBytes"] - 384 * 2**20) > 2**20:
            raise RuntimeError(f"Unexpected {service} image defaults")
        local = probe(service, str(local_heap * 4) + "m", cpu,
                      {"DOTNET_gcServer": "0", "DOTNET_GCHeapHardLimit": hex(local_heap * 2**20)})
        if local["server"] or local["heapBytes"] != local_heap * 2**20:
            raise RuntimeError(f"Unexpected {service} regression profile")
        scaled = probe(service, str(mib) + "m", cpu,
                       {"DOTNET_gcServer": str(int(cpu >= 2)), "DOTNET_GCHeapHardLimitPercent": hex(65)})
        if scaled["server"] != (cpu >= 2) or abs(scaled["heapBytes"] - mib * 2**20 * .65) > 2**20:
            raise RuntimeError(f"Unexpected {service} scaled GC profile")
