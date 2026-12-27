using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Sankrav.Identity.Application.Portal;
using ZXing;

namespace Sankrav.Identity.Application.Unit.Tests;

public sealed partial class AuthenticatorQrTests
{
    [Theory]
    [InlineData("Sankrav")]
    [InlineData("a***@example.com")]
    [InlineData("alexandra.long.account.name+registration@example.test")]
    public void ScannerReadsOriginalEnrollmentUri(string label)
    {
        var uri = TotpAlgorithm.BuildOtpAuthUri("Sankrav Account", label, new string('A', 32));
        var svg = XElement.Parse(InlineQrSvgRenderer.RenderSvg(uri));
        var pixels = Rasterize(svg, out var side);
        var result = new BarcodeReaderGeneric().Decode(pixels, side, side, RGBLuminanceSource.BitmapFormat.Gray8);
        Assert.Equal(uri, result?.Text);
    }

    private static byte[] Rasterize(XElement svg, out int side)
    {
        const int scale = 6;
        side = scale * int.Parse(svg.Attribute("viewBox")!.Value.Split(' ')[2], CultureInfo.InvariantCulture);
        var pixels = new byte[side * side];
        Array.Fill(pixels, byte.MaxValue);
        var path = svg.Element(svg.Name.Namespace + "path")!.Attribute("d")!.Value;
        foreach (Match run in DarkRun().Matches(path))
        {
            var x = scale * int.Parse(run.Groups[1].Value, CultureInfo.InvariantCulture);
            var y = scale * int.Parse(run.Groups[2].Value, CultureInfo.InvariantCulture);
            var width = scale * int.Parse(run.Groups[3].Value, CultureInfo.InvariantCulture);
            for (var row = y; row < y + scale; row++)
            {
                Array.Clear(pixels, (row * side) + x, width);
            }
        }
        return pixels;
    }

    [GeneratedRegex(@"M(\d+),(\d+)h(\d+)v1h-\3z")]
    private static partial Regex DarkRun();
}
