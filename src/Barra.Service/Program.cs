using System.Runtime.Versioning;
using Barra.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

[assembly: SupportedOSPlatform("windows")]

if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22000))
{
    Console.Error.WriteLine("Windows 11 is required.");
    return 2;
}

if (args.Length > 1 || (args.Length == 1 && args[0] != "--console"))
{
    Console.Error.WriteLine("Usage: Barra.Service [--console]");
    return 2;
}

var console = args.Length == 1;
var builder = Host.CreateApplicationBuilder();
builder.Logging.ClearProviders();
builder.Logging.SetMinimumLevel(LogLevel.Error);
if (console)
    builder.Logging.AddSimpleConsole();
else
    builder.Services.AddWindowsService(options => options.ServiceName = Product.ServiceName);
builder.Services.AddSingleton(new RuntimeOptions(console));
builder.Services.AddSingleton<MonitorState>();
builder.Services.AddHostedService<MonitorWorker>();
builder.Services.AddHostedService<PipeWorker>();
await builder.Build().RunAsync();
return 0;
