// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System.IO;
using OpenTelemetry.Obi;

/// <summary>
/// OBI asks the runtime to run this through its diagnostic socket. The runtime requires this name.
/// </summary>
internal static class StartupHook
{
    public static void Initialize()
    {
        string directory = Path.GetDirectoryName(typeof(StartupHook).Assembly.Location)!;
        string settings = Path.Combine(directory, "settings");
        string[] lines = File.ReadAllLines(settings);
        File.Delete(settings);
        Profiler.Load(Path.Combine(directory, "profiler.so"));
        Server.Start(endpoint: lines[0], token: lines[1]);
    }
}
