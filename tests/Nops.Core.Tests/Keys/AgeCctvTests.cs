using System.Security.Cryptography;
using System.Text;
using Nops.Core.Keys;

namespace Nops.Core.Tests.Keys;

/// <summary>
/// Runs the age decryptor against the C2SP/CCTV age test vectors that use an X25519 or hybrid identity.
/// Every vector that is not <c>expect: success</c> must be rejected.
/// </summary>
public class AgeCctvTests
{
    private static readonly string VectorDir = Path.Combine(AppContext.BaseDirectory, "Fixtures", "age-cctv");

    public static IEnumerable<object[]> Vectors() =>
        Directory.GetFiles(VectorDir)
            .Where(f => Path.GetFileName(f) != "README.md")
            .OrderBy(f => f, StringComparer.Ordinal)
            .Select(f => new object[] { Path.GetFileName(f) });

    [Fact]
    public void VectorsArePresent() => Assert.Equal(120, Vectors().Count());

    [Theory]
    [MemberData(nameof(Vectors))]
    public void Vector(string name)
    {
        var raw = File.ReadAllBytes(Path.Combine(VectorDir, name));
        var split = IndexOf(raw, "\n\n"u8);
        Assert.True(split > 0, "vector has no header terminator");

        var headers = Encoding.UTF8.GetString(raw, 0, split)
            .Split('\n')
            .Select(l => l.Split(": ", 2))
            .ToLookup(p => p[0], p => p.Length > 1 ? p[1] : "");
        var body = raw[(split + 2)..];
        if (headers["compressed"].FirstOrDefault() == "zlib")
        {
            using var inflater = new System.IO.Compression.ZLibStream(new MemoryStream(body), System.IO.Compression.CompressionMode.Decompress);
            var inflated = new MemoryStream();
            inflater.CopyTo(inflated);
            body = inflated.ToArray();
        }

        // A vector may list several identities: the first one that does not simply fail to match decides.
        Exception? failure = null;
        byte[]? plaintext = null;
        Assert.NotEmpty(headers["identity"]);
        foreach (var text in headers["identity"])
        {
            Assert.True(AgeIdentity.TryParse(text, out var parsed));
            using var identity = parsed;
            failure = Record.Exception(() => plaintext = AgeDecryptor.Decrypt(body, identity));
            if (failure is not AgeDecryptor.AgeIdentityMismatchException)
                break;
        }

        switch (headers["expect"].Single())
        {
            case "success":
                Assert.Null(failure);
                Assert.Equal(headers["payload"].Single(), Convert.ToHexString(SHA256.HashData(plaintext!)).ToLowerInvariant());
                break;
            case "no match":
                Assert.IsType<AgeDecryptor.AgeIdentityMismatchException>(failure);
                break;
            default:
                Assert.IsType<InvalidDataException>(failure);
                break;
        }
    }

    private static int IndexOf(byte[] haystack, ReadOnlySpan<byte> needle) => haystack.AsSpan().IndexOf(needle);
}
