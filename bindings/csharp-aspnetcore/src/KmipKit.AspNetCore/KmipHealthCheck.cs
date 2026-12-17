using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace KmipKit.AspNetCore;

/// <summary><c>AddHealthChecks().AddKmip()</c>.</summary>
public static class KmipHealthChecksBuilderExtensions
{
    /// <summary>
    /// A check of the server of the <see cref="Pool"/>: healthy when it answers a Discover Versions within
    /// <paramref name="timeout"/> (default 5 seconds). Its data are the versions, or why not, never a secret.
    /// </summary>
    public static IHealthChecksBuilder AddKmip(
        this IHealthChecksBuilder builder,
        string name = "kmip",
        TimeSpan? timeout = null,
        HealthStatus? failureStatus = null,
        IEnumerable<string>? tags = null) =>
        builder.Add(new HealthCheckRegistration(
            name,
            provider => new KmipHealthCheck(provider.GetRequiredService<Pool>()),
            failureStatus,
            tags,
            timeout ?? TimeSpan.FromSeconds(5)));
}

/// <summary>Healthy when the server answers a Discover Versions.</summary>
public sealed class KmipHealthCheck(Pool pool) : IHealthCheck
{
    /// <inheritdoc/>
    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
    {
        try
        {
            string versions = await Task.Run(() =>
            {
                using Client client = pool.Get();
                return string.Join(", ", (client.DiscoverVersions(new DiscoverVersionsRequest()).ProtocolVersions ?? [])
                    .Select(version => version.ProtocolVersionValue()));
            }, cancellationToken).WaitAsync(cancellationToken).ConfigureAwait(false);
            return HealthCheckResult.Healthy(data: new Dictionary<string, object> { ["versions"] = versions });
        }
        catch (KmipException failure)
        {
            return new HealthCheckResult(context.Registration.FailureStatus, failure.Message);
        }
    }
}
