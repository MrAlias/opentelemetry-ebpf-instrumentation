// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using Shop.Delivery;

var port = Environment.GetEnvironmentVariable("PORT") ?? "18091";
var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls($"http://0.0.0.0:{port}");
builder.Logging.SetMinimumLevel(LogLevel.Warning);

var app = builder.Build();
var planner = new DeliveryPlanner();

app.MapGet("/healthz", () => Results.NoContent());
app.MapGet("/delivery", async (string speed, string region) =>
    new { delivery_days = await planner.EstimateDays(speed, region) });

Console.WriteLine($".NET delivery service listening on {port}");
app.Run();
