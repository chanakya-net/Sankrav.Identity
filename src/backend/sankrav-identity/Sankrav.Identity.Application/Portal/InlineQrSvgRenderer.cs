using System.Globalization;
using System.Text;

namespace Sankrav.Identity.Application.Portal;

// Pure zero-dependency ISO/IEC 18004 QR Code (Model 2, Byte mode, ECC Level L, Versions 1..10) inline SVG renderer.
public static class InlineQrSvgRenderer
{
    private readonly record struct QrSpec(int Version, int TotalCodewords, int EcPerBlock, int Blocks, int[] AlignCenters);

    // Level L capacities (bytes): v1=17, v2=32, v3=53, v4=78, v5=106, v6=134, v7=154, v8=192, v9=230, v10=271
    private static readonly QrSpec[] Specs =
    [
        new(1, 26, 7, 1, []),
        new(2, 44, 10, 1, [6, 18]),
        new(3, 70, 15, 1, [6, 22]),
        new(4, 100, 20, 1, [6, 26]),
        new(5, 134, 26, 1, [6, 30]),
        new(6, 172, 18, 2, [6, 34]),
        new(7, 196, 20, 2, [6, 22, 38]),
        new(8, 242, 24, 2, [6, 24, 42]),
        new(9, 292, 30, 2, [6, 26, 46]),
        new(10, 346, 18, 4, [6, 28, 50]),
    ];

    private static readonly byte[] GfExp = BuildGfExp();
    private static readonly byte[] GfLog = BuildGfLog(GfExp);

    public static string RenderSvg(string payload, string ariaLabel = "Authenticator QR code")
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(payload);
        var (size, matrix) = EncodeMatrix(Encoding.UTF8.GetBytes(payload));
        const int quiet = 4;
        var viewSize = size + (quiet * 2);
        var sb = new StringBuilder(size * size * 3);
        sb.Append("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 ");
        sb.Append(viewSize.ToString(CultureInfo.InvariantCulture));
        sb.Append(' ');
        sb.Append(viewSize.ToString(CultureInfo.InvariantCulture));
        sb.Append("\" width=\"320\" height=\"320\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"");
        sb.Append(System.Net.WebUtility.HtmlEncode(ariaLabel));
        sb.Append("\"><rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/><path fill=\"#152d35\" d=\"");

        for (var r = 0; r < size; r++)
        {
            var c = 0;
            while (c < size)
            {
                if (!matrix[(r * size) + c])
                {
                    c++;
                    continue;
                }

                var start = c;
                while (c < size && matrix[(r * size) + c])
                {
                    c++;
                }

                var run = c - start;
                sb.Append('M');
                sb.Append((start + quiet).ToString(CultureInfo.InvariantCulture));
                sb.Append(',');
                sb.Append((r + quiet).ToString(CultureInfo.InvariantCulture));
                sb.Append('h');
                sb.Append(run.ToString(CultureInfo.InvariantCulture));
                sb.Append("v1h-");
                sb.Append(run.ToString(CultureInfo.InvariantCulture));
                sb.Append('z');
            }
        }

        sb.Append("\"/></svg>");
        return sb.ToString();
    }

    internal static (int Size, bool[] Matrix) EncodeMatrix(ReadOnlySpan<byte> data)
    {
        var spec = SelectSpec(data.Length);
        var dataCodewords = spec.TotalCodewords - (spec.EcPerBlock * spec.Blocks);
        var codewords = BuildDataCodewords(data, spec.Version, dataCodewords);
        var interleaved = InterleaveWithEcc(codewords, spec);

        var size = (spec.Version * 4) + 17;
        var modules = new bool[size * size];
        var isFunction = new bool[size * size];
        PlaceFunctionPatterns(modules, isFunction, size, spec);
        PlaceDataBits(modules, isFunction, size, interleaved);
        ApplyMask0AndFormat(modules, isFunction, size, spec.Version);
        return (size, modules);
    }

    private static QrSpec SelectSpec(int byteLen)
    {
        foreach (var spec in Specs)
        {
            var dataCodewords = spec.TotalCodewords - (spec.EcPerBlock * spec.Blocks);
            var headerBits = spec.Version <= 9 ? 12 : 20;
            var capacityBytes = ((dataCodewords * 8) - headerBits) / 8;
            if (byteLen <= capacityBytes)
            {
                return spec;
            }
        }

        throw new ArgumentException("QR payload exceeds supported version 10 capacity.", nameof(byteLen));
    }

    private static byte[] BuildDataCodewords(ReadOnlySpan<byte> data, int version, int totalDataBytes)
    {
        var bits = new List<bool>(totalDataBytes * 8);
        AppendBits(bits, 0b0100, 4); // Byte mode
        AppendBits(bits, data.Length, version <= 9 ? 8 : 16);
        foreach (var b in data)
        {
            AppendBits(bits, b, 8);
        }

        var maxBits = totalDataBytes * 8;
        var terminator = Math.Min(4, maxBits - bits.Count);
        AppendBits(bits, 0, terminator);
        while (bits.Count % 8 != 0)
        {
            bits.Add(false);
        }

        var result = new byte[totalDataBytes];
        var idx = 0;
        for (var i = 0; i < bits.Count; i += 8)
        {
            byte val = 0;
            for (var b = 0; b < 8; b++)
            {
                val = (byte)((val << 1) | (bits[i + b] ? 1 : 0));
            }

            result[idx++] = val;
        }

        byte[] pad = [0xEC, 0x11];
        var padIdx = 0;
        while (idx < totalDataBytes)
        {
            result[idx++] = pad[padIdx++ & 1];
        }

        return result;
    }

    private static byte[] InterleaveWithEcc(byte[] data, QrSpec spec)
    {
        var blocks = spec.Blocks;
        var shortLen = data.Length / blocks;
        var longBlocks = data.Length % blocks;
        var shortBlocks = blocks - longBlocks;
        var dataBlocks = new byte[blocks][];
        var eccBlocks = new byte[blocks][];
        var generator = BuildGeneratorPoly(spec.EcPerBlock);
        var offset = 0;
        for (var i = 0; i < blocks; i++)
        {
            var len = shortLen + (i >= shortBlocks ? 1 : 0);
            dataBlocks[i] = data.AsSpan(offset, len).ToArray();
            offset += len;
            eccBlocks[i] = ComputeReedSolomon(dataBlocks[i], generator);
        }

        var output = new byte[spec.TotalCodewords];
        var pos = 0;
        var maxDataLen = shortLen + (longBlocks > 0 ? 1 : 0);
        for (var col = 0; col < maxDataLen; col++)
        {
            for (var b = 0; b < blocks; b++)
            {
                if (col < dataBlocks[b].Length)
                {
                    output[pos++] = dataBlocks[b][col];
                }
            }
        }

        for (var col = 0; col < spec.EcPerBlock; col++)
        {
            for (var b = 0; b < blocks; b++)
            {
                output[pos++] = eccBlocks[b][col];
            }
        }

        return output;
    }

    private static void PlaceFunctionPatterns(bool[] modules, bool[] isFunction, int size, QrSpec spec)
    {
        PlaceFinder(modules, isFunction, size, 0, 0);
        PlaceFinder(modules, isFunction, size, size - 7, 0);
        PlaceFinder(modules, isFunction, size, 0, size - 7);

        // Timing lines stop at the separators around the three finder patterns.
        for (var i = 8; i < size - 8; i++)
        {
            var dark = (i & 1) == 0;
            SetFunc(modules, isFunction, size, 6, i, dark);
            SetFunc(modules, isFunction, size, i, 6, dark);
        }

        foreach (var r in spec.AlignCenters)
        {
            foreach (var c in spec.AlignCenters)
            {
                if ((r == 6 && c == 6) || (r == 6 && c == size - 7) || (r == size - 7 && c == 6))
                {
                    continue;
                }

                PlaceAlignment(modules, isFunction, size, r, c);
            }
        }

        // Reserve format info + dark module
        for (var i = 0; i <= 8; i++)
        {
            if (i != 6)
            {
                SetFunc(modules, isFunction, size, 8, i, false);
                SetFunc(modules, isFunction, size, i, 8, false);
            }
        }

        for (var i = 0; i < 8; i++)
        {
            SetFunc(modules, isFunction, size, 8, size - 1 - i, false);
            SetFunc(modules, isFunction, size, size - 1 - i, 8, false);
        }

        SetFunc(modules, isFunction, size, size - 8, 8, true);

        if (spec.Version >= 7)
        {
            PlaceVersionInfo(modules, isFunction, size, spec.Version);
        }
    }

    private static void PlaceFinder(bool[] modules, bool[] isFunction, int size, int top, int left)
    {
        for (var dr = -1; dr <= 7; dr++)
        {
            for (var dc = -1; dc <= 7; dc++)
            {
                var r = top + dr;
                var c = left + dc;
                if (r < 0 || r >= size || c < 0 || c >= size)
                {
                    continue;
                }

                var inBorder = dr is 0 or 6 || dc is 0 or 6;
                var inCore = dr is >= 2 and <= 4 && dc is >= 2 and <= 4;
                var inBox = dr is >= 0 and <= 6 && dc is >= 0 and <= 6;
                SetFunc(modules, isFunction, size, r, c, inBox && (inBorder || inCore));
            }
        }
    }

    private static void PlaceAlignment(bool[] modules, bool[] isFunction, int size, int centerR, int centerC)
    {
        for (var dr = -2; dr <= 2; dr++)
        {
            for (var dc = -2; dc <= 2; dc++)
            {
                var dist = Math.Max(Math.Abs(dr), Math.Abs(dc));
                SetFunc(modules, isFunction, size, centerR + dr, centerC + dc, dist != 1);
            }
        }
    }

    private static void PlaceVersionInfo(bool[] modules, bool[] isFunction, int size, int version)
    {
        var rem = version;
        for (var i = 0; i < 12; i++)
        {
            rem = (rem << 1) ^ (((rem >> 11) & 1) * 0x1F25);
        }

        var bits = (version << 12) | rem;
        for (var i = 0; i < 18; i++)
        {
            var dark = ((bits >> i) & 1) != 0;
            var a = size - 11 + (i % 3);
            var b = i / 3;
            SetFunc(modules, isFunction, size, a, b, dark);
            SetFunc(modules, isFunction, size, b, a, dark);
        }
    }

    private static void PlaceDataBits(bool[] modules, bool[] isFunction, int size, byte[] data)
    {
        var bitIndex = 0;
        var totalBits = data.Length * 8;
        var upward = true;
        for (var right = size - 1; right >= 1; right -= 2)
        {
            if (right == 6)
            {
                right = 5;
            }

            for (var step = 0; step < size; step++)
            {
                var r = upward ? size - 1 - step : step;
                for (var dx = 0; dx < 2; dx++)
                {
                    var c = right - dx;
                    var idx = (r * size) + c;
                    if (isFunction[idx])
                    {
                        continue;
                    }

                    var dark = bitIndex < totalBits && ((data[bitIndex >> 3] >> (7 - (bitIndex & 7))) & 1) != 0;
                    modules[idx] = dark;
                    bitIndex++;
                }
            }

            upward = !upward;
        }
    }

    private static void ApplyMask0AndFormat(bool[] modules, bool[] isFunction, int size, int version)
    {
        _ = version;
        // Mask pattern 0: (r + c) % 2 == 0; ECC Level L = 01 -> data = (01 << 3) | 000 = 0b01000
        for (var r = 0; r < size; r++)
        {
            for (var c = 0; c < size; c++)
            {
                var idx = (r * size) + c;
                if (!isFunction[idx] && ((r + c) & 1) == 0)
                {
                    modules[idx] = !modules[idx];
                }
            }
        }

        const int formatData = 0b01_000;
        var rem = formatData;
        for (var i = 0; i < 10; i++)
        {
            rem = (rem << 1) ^ (((rem >> 9) & 1) * 0x537);
        }

        var formatBits = ((formatData << 10) | rem) ^ 0x5412;
        for (var i = 0; i <= 5; i++)
        {
            modules[(i * size) + 8] = ((formatBits >> i) & 1) != 0;
        }

        modules[(7 * size) + 8] = ((formatBits >> 6) & 1) != 0;
        modules[(8 * size) + 8] = ((formatBits >> 7) & 1) != 0;
        modules[(8 * size) + 7] = ((formatBits >> 8) & 1) != 0;
        for (var i = 9; i < 15; i++)
        {
            modules[(8 * size) + (14 - i)] = ((formatBits >> i) & 1) != 0;
        }

        for (var i = 0; i < 8; i++)
        {
            modules[(8 * size) + (size - 1 - i)] = ((formatBits >> i) & 1) != 0;
        }

        for (var i = 8; i < 15; i++)
        {
            modules[((size - 15 + i) * size) + 8] = ((formatBits >> i) & 1) != 0;
        }
    }

    private static void SetFunc(bool[] modules, bool[] isFunction, int size, int r, int c, bool dark)
    {
        var idx = (r * size) + c;
        modules[idx] = dark;
        isFunction[idx] = true;
    }

    private static void AppendBits(List<bool> bits, int value, int count)
    {
        for (var i = count - 1; i >= 0; i--)
        {
            bits.Add(((value >> i) & 1) != 0);
        }
    }

    private static byte[] BuildGeneratorPoly(int degree)
    {
        var poly = new byte[degree + 1];
        poly[0] = 1;
        for (var i = 0; i < degree; i++)
        {
            var root = GfExp[i];
            for (var j = i + 1; j >= 1; j--)
            {
                poly[j] = (byte)(GfMul(poly[j], root) ^ poly[j - 1]);
            }

            poly[0] = GfMul(poly[0], root);
        }

        Array.Reverse(poly);
        return poly;
    }

    private static byte[] ComputeReedSolomon(byte[] data, byte[] generator)
    {
        var ecLen = generator.Length - 1;
        var rem = new byte[ecLen];
        foreach (var b in data)
        {
            var factor = (byte)(b ^ rem[0]);
            Array.Copy(rem, 1, rem, 0, ecLen - 1);
            rem[ecLen - 1] = 0;
            for (var i = 0; i < ecLen; i++)
            {
                rem[i] ^= GfMul(generator[i + 1], factor);
            }
        }

        return rem;
    }

    private static byte GfMul(byte a, byte b) =>
        a == 0 || b == 0 ? (byte)0 : GfExp[(GfLog[a] + GfLog[b]) % 255];

    private static byte[] BuildGfExp()
    {
        var exp = new byte[512];
        var v = 1;
        for (var i = 0; i < 255; i++)
        {
            exp[i] = (byte)v;
            v <<= 1;
            if ((v & 0x100) != 0)
            {
                v ^= 0x11D;
            }
        }

        for (var i = 255; i < 512; i++)
        {
            exp[i] = exp[i - 255];
        }

        return exp;
    }

    private static byte[] BuildGfLog(byte[] exp)
    {
        var log = new byte[256];
        for (var i = 0; i < 255; i++)
        {
            log[exp[i]] = (byte)i;
        }

        return log;
    }
}
