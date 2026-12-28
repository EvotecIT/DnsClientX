using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace DnsClientX.Tests;

/// <summary>The Hedged strategy asks another server only when the first one is slow or fails.</summary>
[Collection("NoParallel")]
public class DnsMultiResolverHedgedTests {
    private static readonly TimeSpan Never = Timeout.InfiniteTimeSpan;

    /// <summary>A server that answers in time gets the only query.</summary>
    [Fact]
    public Task FastServerGetsTheOnlyQuery() => RunAsync(TimeSpan.FromSeconds(5), 4, async (resolver, asked) => {
        DnsResponse response = await resolver.QueryAsync("example.com", DnsRecordType.A);
        Assert.Equal("e1", response.UsedEndpoint!.Host);
        Assert.Equal(new[] { "e1" }, asked);
    }, _ => (TimeSpan.Zero, DnsResponseCode.NoError));

    /// <summary>The longest possible delay works like any other.</summary>
    [Fact]
    public Task LongestDelayIsAccepted() => RunAsync(TimeSpan.MaxValue, 2, async (resolver, asked) => {
        DnsResponse response = await resolver.QueryAsync("example.com", DnsRecordType.A);
        Assert.Equal("e1", response.UsedEndpoint!.Host);
        Assert.Equal(new[] { "e1" }, asked);
    }, _ => (TimeSpan.FromMilliseconds(20), DnsResponseCode.NoError));

    /// <summary>A silent server is covered by the next one, and its own query is canceled.</summary>
    [Fact]
    public async Task SlowServerIsCoveredByTheNext() {
        var canceled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        await RunAsync(TimeSpan.FromMilliseconds(50), 4, async (resolver, asked) => {
            DnsResponse response = await resolver.QueryAsync("example.com", DnsRecordType.A);
            Assert.Equal("e2", response.UsedEndpoint!.Host);
            Assert.Equal(new[] { "e1", "e2" }, asked);
            Assert.Same(canceled.Task, await Task.WhenAny(canceled.Task, Task.Delay(5000)));
        }, host => (host == "e1" ? Never : TimeSpan.Zero, DnsResponseCode.NoError), () => canceled.TrySetResult(true));
    }

    /// <summary>The first server still wins when it answers before the second.</summary>
    [Fact]
    public async Task LateAnswerOfTheFirstServerCounts() {
        var secondAsked = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        await RunAsync(TimeSpan.FromMilliseconds(20), 2, async (resolver, asked) => {
            DnsResponse response = await resolver.QueryAsync("example.com", DnsRecordType.A);
            Assert.Equal("e1", response.UsedEndpoint!.Host);
            Assert.Equal(new[] { "e1", "e2" }, asked);
        }, host => (host == "e1" ? TimeSpan.Zero : Never, DnsResponseCode.NoError), beforeAnswer: host => {
            if (host == "e1") {
                return secondAsked.Task;
            }
            secondAsked.TrySetResult(true);
            return Task.CompletedTask;
        });
    }

    /// <summary>A failure moves on at once, without waiting for the delay.</summary>
    [Fact]
    public Task FailureAsksTheNextServerAtOnce() => RunAsync(TimeSpan.FromSeconds(30), 4, async (resolver, asked) => {
        var elapsed = Stopwatch.StartNew();
        DnsResponse response = await resolver.QueryAsync("example.com", DnsRecordType.A);
        Assert.Equal("e3", response.UsedEndpoint!.Host);
        Assert.Equal(new[] { "e1", "e2", "e3" }, asked);
        Assert.True(elapsed.Elapsed < TimeSpan.FromSeconds(10), elapsed.Elapsed.ToString());
    }, host => (TimeSpan.Zero, host == "e3" ? DnsResponseCode.NXDomain : DnsResponseCode.ServerFailure));

    /// <summary>When every server fails, each was asked once and the failure is returned.</summary>
    [Fact]
    public Task AllFailuresReturnAnError() => RunAsync(TimeSpan.FromMilliseconds(20), 4, async (resolver, asked) => {
        DnsResponse response = await resolver.QueryAsync("example.com", DnsRecordType.A);
        Assert.Equal(DnsResponseCode.Refused, response.Status);
        Assert.Equal(new[] { "e1", "e2", "e3" }, asked);
    }, _ => (TimeSpan.Zero, DnsResponseCode.Refused));

    /// <summary>MaxParallelism also limits how many servers one lookup asks at the same time.</summary>
    [Fact]
    public Task ParallelismLimitHolds() => RunAsync(TimeSpan.FromMilliseconds(10), 2, async (resolver, asked) => {
        using var cancellation = new CancellationTokenSource(500);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => resolver.QueryAsync("example.com", DnsRecordType.A, cancellation.Token));
        Assert.Equal(new[] { "e1", "e2" }, asked);
    }, _ => (Never, DnsResponseCode.NoError));

    /// <summary>Canceling during the delay ends the lookup without asking another server.</summary>
    [Fact]
    public Task CancelingDuringTheDelayAsksNobodyElse() => RunAsync(TimeSpan.FromSeconds(30), 4, async (resolver, asked) => {
        using var cancellation = new CancellationTokenSource(100);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => resolver.QueryAsync("example.com", DnsRecordType.A, cancellation.Token));
        Assert.Equal(new[] { "e1" }, asked);
    }, _ => (Never, DnsResponseCode.NoError));

    private static async Task RunAsync(TimeSpan delay, int parallelism, Func<DnsMultiResolver, ConcurrentQueue<string>, Task> test,
        Func<string, (TimeSpan Delay, DnsResponseCode Code)> server, Action? onCanceled = null, Func<string, Task>? beforeAnswer = null) {
        var asked = new ConcurrentQueue<string>();
        DnsMultiResolver.ResolveOverride = async (endpoint, name, type, token) => {
            asked.Enqueue(endpoint.Host!);
            (TimeSpan wait, DnsResponseCode code) = server(endpoint.Host!);
            try {
                if (beforeAnswer != null) {
                    await Task.WhenAny(beforeAnswer(endpoint.Host!), Task.Delay(Timeout.Infinite, token));
                }
                await Task.Delay(wait, token);
            } catch (OperationCanceledException) {
                onCanceled?.Invoke();
                throw;
            }
            return new DnsResponse {
                Status = code,
                Questions = new[] { new DnsQuestion { Name = name, OriginalName = name, Type = type } }
            };
        };
        try {
            using var resolver = new DnsMultiResolver(
                new[] { "e1", "e2", "e3" }.Select(host => new DnsResolverEndpoint { Host = host, Port = 53, Transport = Transport.Udp }),
                new MultiResolverOptions {
                    Strategy = MultiResolverStrategy.Hedged, HedgeDelay = delay, MaxParallelism = parallelism,
                    DefaultTimeout = TimeSpan.FromSeconds(20)
                });
            await test(resolver, asked);
        } finally {
            DnsMultiResolver.ResolveOverride = null;
        }
    }
}
