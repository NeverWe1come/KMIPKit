#nullable enable

using System;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

internal static class Profiles
{
    internal static int Run()
    {
        try
        {
            string? file = Common.Variable("KMIP_PROFILE_FILE");
            if (file is not null)
            {
                Profile.Load(file);
            }

            // Server 1: standard KMIP.
            using (var standard = Client.Connect(Common.StandardOptions()))
            {
                Console.WriteLine($"server 1: KMIP {standard.Version.Label()}, detected: {standard.DetectProfile()}");
            }

            // Server 2: with a server profile (default: Cosmian KMS 5.30.0).
            Profile secondProfile = Common.SelectedProfile() ?? Profile.Find("Cosmian KMS", "5.30.0");
            ClientOptions secondOpts = Common.StandardOptions().WithProfile(secondProfile);
            string? secondPort = Common.Variable("KMIP_PROFILE_PORT");
            if (secondPort is not null) secondOpts.WithPort(Common.ParsePort(secondPort));
            if (Common.Variable("KMIP_PROFILE_HTTPS") is not null)
            {
                secondOpts.WithHttps(true).WithEncoding(Encoding.Json);
            }

            using (var profiled = Client.Connect(secondOpts))
            {
                Console.WriteLine($"server 2 ({secondProfile}): KMIP {profiled.Version.Label()}, detected: {profiled.DetectProfile()}");
                var q = profiled.Send(
                    new QueryRequest().WithQueryFunctions([QueryFunction.QueryOperations]),
                    new Call().WithMaskNames(MaskNames.Number));
                Console.WriteLine($"operations: {q.Operations?.Count ?? 0}");
            }
            return 0;
        }
        catch (KmipException ex)
        {
            return Common.Report(ex);
        }
    }
}
