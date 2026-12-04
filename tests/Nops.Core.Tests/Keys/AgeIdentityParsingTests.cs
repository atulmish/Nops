using Nops.Core.Keys;

namespace Nops.Core.Tests.Keys;

public class AgeIdentityParsingTests
{
    // Test-only keys from the age test vectors.
    private const string Key = "AGE-SECRET-KEY-1EGTZVFFV20835NWYV6270LXYVK2VKNX2MMDKWYKLMGR48UAWX40Q2P2LM0";
    private const string HybridKey = "AGE-SECRET-KEY-PQ-1HZLGZUPT4ETPKDEV8HSGFDCYZ4E522W0A7PU2LHT8EH9W6YLNC3SW78XKG";

    [Fact]
    public void ParsesValidIdentities()
    {
        Assert.True(AgeIdentity.TryParse(Key, out var x25519));
        Assert.IsType<AgeX25519Identity>(x25519);
        Assert.True(AgeIdentity.TryParse(HybridKey, out var hybrid));
        Assert.IsType<AgeHybridIdentity>(hybrid);
    }

    [Theory]
    [InlineData(Key)]
    [InlineData(HybridKey)]
    public void ToleratesSurroundingWhitespace(string key) =>
        Assert.True(AgeIdentity.TryParse($"  {key}\n", out _));

    [Theory]
    [InlineData("")]
    [InlineData("AGE-SECRET-KEY-1")]
    [InlineData("age1ysj5akk3pp2sd0pazqw0xd4ysj3tkhh27e0wkwee82scz9hep3nsq0ey4g")]           // a recipient, not an identity
    [InlineData("AGE-SECRET-KEY-PQ-1")]
    public void RejectsOtherInput(string text) => Assert.False(AgeIdentity.TryParse(text, out _));

    [Theory]
    [InlineData(Key)]
    [InlineData(HybridKey)]
    public void RejectsBadChecksum(string key)
    {
        var corrupted = key[..^1] + (key[^1] == 'Q' ? 'P' : 'Q');
        Assert.False(AgeIdentity.TryParse(corrupted, out _));
    }

    [Theory]
    [InlineData(Key)]
    [InlineData(HybridKey)]
    public void RejectsLowercaseAndMixedCase(string key)
    {
        Assert.False(AgeIdentity.TryParse(key.ToLowerInvariant(), out _));
        Assert.False(AgeIdentity.TryParse(key[..40] + key[40..].ToLowerInvariant(), out _));
    }
}

public class AgeMasterKeyTests
{
    private const string Key = "AGE-SECRET-KEY-1EGTZVFFV20835NWYV6270LXYVK2VKNX2MMDKWYKLMGR48UAWX40Q2P2LM0";

    private const string HybridKey = "AGE-SECRET-KEY-PQ-1HZLGZUPT4ETPKDEV8HSGFDCYZ4E522W0A7PU2LHT8EH9W6YLNC3SW78XKG";

    private static string Vector(string name)
    {
        var raw = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Fixtures", "age-cctv", name));
        var split = System.Text.Encoding.Latin1.GetString(raw).IndexOf("\n\n", StringComparison.Ordinal);
        return System.Text.Encoding.Latin1.GetString(raw[(split + 2)..]);
    }

    [Fact]
    public async Task ArmoredFile_DecryptsWithMatchingKey() =>
        Assert.NotNull(await new AgeMasterKey(Key).DecryptShareAsync(Vector("armor_x25519")));

    [Fact]
    public async Task FileForAnotherKey_ReturnsNull() =>
        Assert.Null(await new AgeMasterKey(Key).DecryptShareAsync(Vector("x25519_no_match")));

    [Fact]
    public async Task HybridKeyAndX25519File_ReturnsNull() =>
        Assert.Null(await new AgeMasterKey(HybridKey).DecryptShareAsync(Vector("armor_x25519")));

    [Fact]
    public async Task InvalidPrivateKey_ReturnsNull() =>
        Assert.Null(await new AgeMasterKey("not a key").DecryptShareAsync(Vector("armor_x25519")));

    [Fact]
    public async Task TamperedFile_ThrowsInsteadOfLookingLikeAWrongKey() =>
        await Assert.ThrowsAsync<InvalidDataException>(() => new AgeMasterKey(Key).DecryptShareAsync(Vector("hmac_bad")));
}
