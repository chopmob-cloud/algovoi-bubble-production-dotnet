using AlgoVoi.BubbleProduction;
using Xunit;

namespace AlgoVoi.BubbleProduction.Tests;

public sealed class ScaffoldTests
{
    [Fact]
    public void MetadataMatchesFrozenCorePin()
    {
        Assert.Equal("0.1.2", ProductionInfo.OverlayVersion);
        Assert.Equal("1.0.1", ProductionInfo.CoreVersion);
        Assert.Equal("da3bfef5aa67e67dfbf50ac3f0cd66c77f6cc530", ProductionInfo.CoreCommit);
        Assert.Equal("c6ee5bac64cd466317650e0c80614005a11085db", ProductionInfo.CoreTagPoint);
        Assert.Equal(
            "b20ffb376701d8adc9f1547c6830799993163932a6dc975dd81231679140c4fc",
            ProductionInfo.CoreSourceDigest);
    }
}
