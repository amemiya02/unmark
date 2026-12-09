using Unmark.App.Core;
using Unmark.Client;

namespace Unmark.App.Tests;

public class ServiceControlTests
{
    [Theory]
    [InlineData(@"C:\Windows\System32", @"C:\Windows\System32\sc.exe")]
    [InlineData(@"C:\Windows\System32\", @"C:\Windows\System32\sc.exe")]
    public void BuildsAbsoluteScPath(string systemDir, string expected) =>
        Assert.Equal(expected, ServiceControl.ScPath(systemDir), StringComparer.OrdinalIgnoreCase);

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("System32")]
    [InlineData(@".\System32")]
    public void RejectsNonAbsoluteSystemDirectory(string? systemDir) =>
        Assert.Throws<ArgumentException>(() => ServiceControl.ScPath(systemDir!));

    [Fact]
    public void BuildsFixedStartArguments() =>
        Assert.Equal("start UnmarkSvc", ServiceControl.StartArguments());

    [Theory]
    [InlineData(false, false, WindowsServiceState.Stopped, true)]
    [InlineData(true, false, WindowsServiceState.Stopped, false)]
    [InlineData(false, true, WindowsServiceState.Stopped, false)]
    [InlineData(false, false, WindowsServiceState.Running, false)]
    [InlineData(false, false, WindowsServiceState.StartPending, false)]
    [InlineData(false, false, WindowsServiceState.StopPending, false)]
    [InlineData(false, false, WindowsServiceState.NotInstalled, false)]
    [InlineData(false, false, WindowsServiceState.Paused, false)]
    [InlineData(false, false, WindowsServiceState.ContinuePending, false)]
    [InlineData(false, false, WindowsServiceState.PausePending, false)]
    [InlineData(false, false, WindowsServiceState.Unknown, false)]
    public void OffersStartOnlyWhenDisconnectedRealServiceIsStopped(
        bool isConnected, bool isDevPipe, WindowsServiceState state, bool expected) =>
        Assert.Equal(expected, ServiceControl.CanOfferStart(isConnected, isDevPipe, state));

    [Theory]
    [InlineData(0, ServiceStartOutcome.Started)]
    [InlineData(1056, ServiceStartOutcome.AlreadyRunning)]
    [InlineData(5, ServiceStartOutcome.AccessDenied)]
    [InlineData(1058, ServiceStartOutcome.Disabled)]
    [InlineData(1060, ServiceStartOutcome.NotInstalled)]
    [InlineData(1, ServiceStartOutcome.Failed)]
    [InlineData(1053, ServiceStartOutcome.Failed)]
    [InlineData(-1, ServiceStartOutcome.Failed)]
    public void ClassifiesScStartExitCodes(int exitCode, ServiceStartOutcome expected) =>
        Assert.Equal(expected, ServiceControl.ClassifyExitCode(exitCode));

    [Fact]
    public void MapsFailureOutcomesToMessageKeys()
    {
        Assert.Null(ServiceControl.OutcomeMessageKey(ServiceStartOutcome.Started));
        Assert.Null(ServiceControl.OutcomeMessageKey(ServiceStartOutcome.AlreadyRunning));
        Assert.Equal("ServiceStart_AccessDenied", ServiceControl.OutcomeMessageKey(ServiceStartOutcome.AccessDenied));
        Assert.Equal("ServiceStart_Disabled", ServiceControl.OutcomeMessageKey(ServiceStartOutcome.Disabled));
        Assert.Equal("ServiceStart_NotInstalled", ServiceControl.OutcomeMessageKey(ServiceStartOutcome.NotInstalled));
        Assert.Equal("ServiceStart_Failed", ServiceControl.OutcomeMessageKey(ServiceStartOutcome.Failed));
    }
}
