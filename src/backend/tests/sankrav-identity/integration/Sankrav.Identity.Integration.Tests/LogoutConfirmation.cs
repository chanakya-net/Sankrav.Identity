using System.Net;
using Microsoft.AspNetCore.WebUtilities;

namespace Sankrav.Identity.Integration.Tests;

internal static class LogoutConfirmation
{
    internal static async Task<HttpResponseMessage> SubmitAsync(HttpClient browser, string url)
    {
        using var prompt = await browser.GetAsync(url);
        Assert.Equal(HttpStatusCode.Redirect, prompt.StatusCode);
        var location = prompt.Headers.Location!.OriginalString;
        Assert.StartsWith("/Account/ConfirmLogout?", location, StringComparison.Ordinal);
        var ticket = QueryHelpers.ParseQuery(new Uri(browser.BaseAddress!, location).Query)["ticket"].ToString();
        using var page = await browser.GetAsync(location);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        var html = await page.Content.ReadAsStringAsync();
        Assert.Contains("name=\"ticket\"", html, StringComparison.Ordinal);
        var fields = new Dictionary<string, string> { ["ticket"] = ticket };
        using var missingBody = new FormUrlEncodedContent(fields);
        using var missing = await browser.PostAsync("/Account/ConfirmLogout", missingBody);
        Assert.Equal(HttpStatusCode.BadRequest, missing.StatusCode);
        fields["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(html);
        fields["ticket"] = ticket + "x";
        using var alteredBody = new FormUrlEncodedContent(fields);
        using var altered = await browser.PostAsync("/Account/ConfirmLogout", alteredBody);
        Assert.Equal(HttpStatusCode.BadRequest, altered.StatusCode);
        fields["ticket"] = ticket;
        using var resultBody = new FormUrlEncodedContent(fields);
        var result = await browser.PostAsync("/Account/ConfirmLogout", resultBody);
        Assert.Equal(HttpStatusCode.SeeOther, result.StatusCode);
        return result;
    }
}
