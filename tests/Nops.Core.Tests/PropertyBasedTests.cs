using System.Globalization;
using System.Text;
using FsCheck;
using FsCheck.Fluent;
using Nops.Core.Crypto;
using Nops.Core.Keys;
using Nops.Core.Stores;

namespace Nops.Core.Tests;

/// <summary>
/// Property-based tests: FsCheck generates hundreds of random inputs and checks laws that must hold for every
/// one of them. A failure prints the seed that reproduces it. They complement the fixed examples and the
/// mutation test by exploring inputs nobody thought of.
/// </summary>
public class PropertyBasedTests
{
    private const int Tests = 500;

    private static void Run(Property property) =>
        Check.One(Config.QuickThrowOnFailure.WithMaxTest(Tests), property);

    private static Arbitrary<string> Strings => ArbMap.Default.ArbFor<string>();

    private static Arbitrary<byte[]> Bytes => ArbMap.Default.ArbFor<byte[]>();

    private static bool IsDocumented(Exception ex) => ex is
        InvalidDataException or
        InvalidOperationException or
        MacMismatchException or
        SopsMetadataException or
        NotSupportedException or
        ArgumentException or
        FormatException or
        System.Text.Json.JsonException or
        YamlDotNet.Core.YamlException or
        AgeDecryptor.AgeIdentityMismatchException;

    // ---- age -------------------------------------------------------------------------------------------

    [Fact]
    public void Bech32DecodingNeverThrows() =>
        Run(Prop.ForAll(Strings, text =>
        {
            AgeBech32.TryDecode(text ?? string.Empty, out _, out _);
            return true;
        }));

    [Fact]
    public void ParsingAnIdentityNeverThrows() =>
        Run(Prop.ForAll(Strings, text =>
        {
            AgeIdentity.TryParse(text ?? string.Empty, out _);
            return true;
        }));

    [Fact]
    public void OnlyThirtyTwoByteSecretsOfAKnownTypeAreIdentities()
    {
        var inputs =
            from hrp in Gen.Elements("AGE-SECRET-KEY-", "AGE-SECRET-KEY-PQ-", "AGE-SECRET-KEY-TAG-", "AGE1PQ")
            from length in Gen.Frequency((3, Gen.Constant(32)), (1, Gen.Choose(0, 80)))
            from secret in ArbMap.Default.GeneratorFor<byte>().ArrayOf(length)
            select (hrp, secret);

        Run(Prop.ForAll(inputs.ToArbitrary(), input =>
        {
            var parsed = AgeIdentity.TryParse(Bech32Encode(input.hrp, input.secret), out var identity);
            var expected = (input.hrp, input.secret.Length) switch
            {
                ("AGE-SECRET-KEY-", 32) => typeof(AgeX25519Identity),
                ("AGE-SECRET-KEY-PQ-", 32) => typeof(AgeHybridIdentity),
                _ => null,
            };
            return parsed == (expected != null) && identity?.GetType() == expected;
        }));
    }

    private static string Bech32Encode(string hrp, byte[] data)
    {
        const string charset = "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L";
        uint[] generator = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

        var bits = string.Concat(data.Select(b => Convert.ToString(b, 2).PadLeft(8, '0')));
        var words = bits.Chunk(5).Select(c => Convert.ToInt32(new string(c).PadRight(5, '0'), 2)).ToList();

        var lower = hrp.ToLowerInvariant();
        uint checksum = 1;
        foreach (var v in lower.Select(c => c >> 5).Append(0).Concat(lower.Select(c => c & 31)).Concat(words).Concat(new int[6]))
        {
            var top = checksum >> 25;
            checksum = ((checksum & 0x1ffffff) << 5) ^ (uint)v;
            for (var i = 0; i < 5; i++)
                checksum ^= ((top >> i) & 1) * generator[i];
        }

        checksum ^= 1;
        words.AddRange(Enumerable.Range(0, 6).Select(i => (int)((checksum >> (5 * (5 - i))) & 31)));
        return hrp + "1" + string.Concat(words.Select(w => charset[w]));
    }

    private const string HybridKey = "AGE-SECRET-KEY-PQ-1HZLGZUPT4ETPKDEV8HSGFDCYZ4E522W0A7PU2LHT8EH9W6YLNC3SW78XKG";

    private static AgeIdentity Identity(string key) =>
        AgeIdentity.TryParse(key, out var identity) ? identity : throw new ArgumentException("not an age identity", nameof(key));

    /// <summary>The encapsulated key and wrapped file key of the CCTV <c>hybrid</c> vector, whose file key is known.</summary>
    private static (byte[] Enc, byte[] Body) HybridVectorStanza()
    {
        var lines = File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "Fixtures", "age-cctv", "hybrid"), Encoding.Latin1);
        var start = Array.FindIndex(lines, l => l.StartsWith("-> mlkem768x25519 ", StringComparison.Ordinal));
        return (Convert.FromBase64String(Pad(lines[start].Split(' ')[2])), Convert.FromBase64String(Pad(lines[start + 1])));

        static string Pad(string s) => s.PadRight((s.Length + 3) / 4 * 4, '=');
    }

    private static AgeDecryptor.Stanza HybridStanza(byte[] enc, byte[] body) =>
        new("mlkem768x25519", [Convert.ToBase64String(enc).TrimEnd('=')], body);

    [Fact]
    public void FlippingAnyBitOfAHybridStanzaMakesItNotMatch()
    {
        using var identity = Identity(HybridKey);
        var (enc, body) = HybridVectorStanza();
        Assert.Equal("YELLOW SUBMARINE"u8.ToArray(), identity.Unwrap(HybridStanza(enc, body)));

        Run(Prop.ForAll(Gen.Choose(0, ((enc.Length + body.Length) * 8) - 1).ToArbitrary(), bit =>
        {
            byte[] flipped = [.. enc, .. body];
            flipped[bit / 8] ^= (byte)(1 << (bit % 8));
            return identity.Unwrap(HybridStanza(flipped[..enc.Length], flipped[enc.Length..])) == null;
        }));
    }

    [Fact]
    public void HybridStanzasOfTheWrongSizeAreMalformed()
    {
        using var identity = Identity(HybridKey);
        var (enc, body) = HybridVectorStanza();
        var sizes =
            from encLength in Gen.OneOf(Gen.Constant(enc.Length), Gen.Choose(0, 1300))
            from bodyLength in Gen.OneOf(Gen.Constant(body.Length), Gen.Choose(0, 100))
            where encLength != enc.Length || bodyLength != body.Length
            select (encLength, bodyLength);

        Run(Prop.ForAll(sizes.ToArbitrary(), size =>
        {
            var resizedEnc = enc;
            var resizedBody = body;
            Array.Resize(ref resizedEnc, size.encLength);
            Array.Resize(ref resizedBody, size.bodyLength);
            return Record.Exception(() => identity.Unwrap(HybridStanza(resizedEnc, resizedBody))) is InvalidDataException;
        }));
    }

    [Theory]
    [InlineData("AGE-SECRET-KEY-1EGTZVFFV20835NWYV6270LXYVK2VKNX2MMDKWYKLMGR48UAWX40Q2P2LM0")]
    [InlineData(HybridKey)]
    public void DecryptingArbitraryBytesFailsOnlyWithAgeErrors(string key)
    {
        using var identity = Identity(key);
        var intro = Encoding.ASCII.GetBytes("age-encryption.org/v1\n");

        // Half of the inputs start with a valid intro line so that the header parser is reached.
        var inputs =
            from bytes in Bytes.Generator
            from withIntro in Gen.Elements(true, false)
            select withIntro ? [.. intro, .. bytes ?? []] : bytes ?? [];

        Run(Prop.ForAll(inputs.ToArbitrary(), input =>
        {
            try
            {
                AgeDecryptor.Decrypt(input, identity);
                return true;
            }
            catch (Exception ex) when (ex is InvalidDataException or AgeDecryptor.AgeIdentityMismatchException)
            {
                return true;
            }
        }));
    }

    // ---- number and value encoding ---------------------------------------------------------------------

    private static readonly Gen<double> FiniteDoubles =
        ArbMap.Default.GeneratorFor<long>()
            .Select(BitConverter.Int64BitsToDouble)
            .Where(double.IsFinite);

    [Fact]
    public void EncodedDoublesParseBackExactly() =>
        // sops hashes floats with Go's shortest round-trip format, so the text must read back to the same number.
        Run(Prop.ForAll(FiniteDoubles.ToArbitrary(), value =>
        {
            var text = Encoding.UTF8.GetString(ToBytes.Convert(value));

            return double.Parse(text, NumberStyles.Float, CultureInfo.InvariantCulture).Equals(value)
                || (value == 0 && double.Parse(text, CultureInfo.InvariantCulture) == 0);
        }));

    [Fact]
    public void EncodedFloatsParseBackExactly() =>
        Run(Prop.ForAll(FiniteDoubles.Select(d => (float)d).Where(float.IsFinite).ToArbitrary(), value =>
        {
            var text = Encoding.UTF8.GetString(ToBytes.Convert(value));

            return float.Parse(text, NumberStyles.Float, CultureInfo.InvariantCulture).Equals(value)
                || (value == 0 && float.Parse(text, CultureInfo.InvariantCulture) == 0);
        }));

    [Fact]
    public void EncodedIntegersAreTheirDecimalText() =>
        Run(Prop.ForAll(ArbMap.Default.ArbFor<long>(), value =>
            Encoding.UTF8.GetString(ToBytes.Convert(value)) == value.ToString(CultureInfo.InvariantCulture)));

    [Fact]
    public void DotenvNewlineEscapingRoundTripsForEveryValueWithoutALiteralBackslashN() =>
        // The sops dotenv format writes a newline as the two characters \n and reads them back as a newline.
        // That is lossy for a value that already contains a literal backslash followed by n, in sops itself as
        // well, so the law holds for every other value (see the example below).
        Run(Prop.ForAll(Strings, text =>
        {
            text ??= string.Empty;
            return text.Contains("\\n", StringComparison.Ordinal)
                || DotenvStore.UnescapeNewlines(DotenvStore.EscapeNewlines(text)) == text;
        }));

    [Fact]
    public void ALiteralBackslashNInADotenvValueReadsBackAsANewlineLikeSops() =>
        Assert.Equal("a\nb", DotenvStore.UnescapeNewlines("a\\nb"));

    [Fact]
    public void ParsingAnEncryptedValueNeverThrows() =>
        Run(Prop.ForAll(Strings, text =>
        {
            EncryptedValueParser.TryParse(text ?? string.Empty, out _);
            return true;
        }));

    // ---- Shamir secret sharing -------------------------------------------------------------------------

    [Fact]
    public void AnyThresholdSizedSubsetOfSharesRecoversTheSecret()
    {
        var inputs =
            from secret in Gen.ListOf(Gen.Choose(0, 255).Select(i => (byte)i), 32)
            from shares in Gen.Choose(2, 8)
            from threshold in Gen.Choose(2, shares)
            from seed in Gen.Choose(0, int.MaxValue)
            select (secret: secret.ToArray(), shares, threshold, seed);

        Run(Prop.ForAll(inputs.ToArbitrary(), input =>
        {
            var parts = Shamir.Split(input.secret, input.shares, input.threshold);
            var random = new Random(input.seed);
            var subset = parts.OrderBy(_ => random.Next()).Take(input.threshold).ToArray();

            return Shamir.Combine(subset).SequenceEqual(input.secret);
        }));
    }

    // ---- file formats ----------------------------------------------------------------------------------

    [Theory]
    [InlineData("yaml")]
    [InlineData("json")]
    [InlineData("dotenv")]
    [InlineData("ini")]
    [InlineData("binary")]
    public async Task LoadingArbitraryTextFailsOnlyWithDocumentedErrors(string kind)
    {
        var options = new SopsOptions { UseSopsEnvironment = false };
        var rejected = new List<string>();

        // Property generation is synchronous, so collect any undocumented failure and assert afterwards.
        Run(Prop.ForAll(Strings, text =>
        {
            try
            {
                SopsFile.DecryptToDictionaryAsync(Encoding.UTF8.GetBytes(text ?? string.Empty), kind, options)
                    .GetAwaiter().GetResult();
            }
            catch (Exception ex) when (IsDocumented(ex))
            {
            }
            catch (Exception ex)
            {
                rejected.Add($"{ex.GetType().Name}: {ex.Message} for input {Escape(text)}");
            }

            return true;
        }));

        await Task.CompletedTask;
        Assert.True(rejected.Count == 0, string.Join(Environment.NewLine, rejected.Take(5)));
    }

    private static string Escape(string? text) =>
        text is null ? "null" : "\"" + text.Replace("\n", "\\n", StringComparison.Ordinal).Replace("\r", "\\r", StringComparison.Ordinal) + "\"";
}
