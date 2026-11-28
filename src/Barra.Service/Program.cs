using System.Runtime.Versioning;
using Barra.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

[assembly: SupportedOSPlatform("windows")]

// Build 17763 is Windows 10 version 1809 and Windows Server 2019, the first with the delete-by-handle call the shield uses.
if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 17763))
{
    Console.Error.WriteLine("Windows 10 version 1809, Windows 11 or Windows Server 2019 or later is required.");
    return 2;
}

// --console runs under the caller's account on a separate pipe. Without --state it only reads Windows
// posture. With --state it also runs the shield against DIRECTORY\watch, never against real user folders.
RuntimeOptions? options = args switch
{
    [] => new(false, null),
    ["--console"] => new(true, null),
    ["--console", "--state", var directory] when Directory.Exists(directory) => new(true, Path.GetFullPath(directory)),
    _ => null
};
if (options is null)
{
    Console.Error.WriteLine("Usage: Barra.Service [--console [--state EXISTING_DIRECTORY]]");
    return 2;
}

var builder = Host.CreateApplicationBuilder();
builder.Logging.ClearProviders();
builder.Logging.SetMinimumLevel(LogLevel.Warning);
if (options.ConsoleMode)
    builder.Logging.AddSimpleConsole();
else
    builder.Services.AddWindowsService(service => service.ServiceName = Product.ServiceName);
builder.Services.AddSingleton(options);
builder.Services.AddSingleton<MonitorState>();
builder.Services.AddSingleton<PolicyState>();
builder.Services.AddSingleton<ShieldCounters>();
builder.Services.AddSingleton<DetectionLog>();
builder.Services.AddHostedService<MonitorWorker>();
builder.Services.AddHostedService<ShieldWorker>();
builder.Services.AddHostedService<PipeWorker>();
await builder.Build().RunAsync();
return 0;
