using FluentValidation;
using FluentValidation.Results;
using Npgsql;
using Sankrav.Identity.Infrastructure.Logging;
using Sankrav.Identity.Infrastructure.PublicErrors;
using Serilog.Core;
using Serilog.Events;
using Serilog.Parsing;

namespace Sankrav.Identity.Infrastructure.Unit.Tests;

internal sealed class CapturingSink : ILogEventSink, IDisposable
{
    public List<LogEvent> Events { get; } = [];
    public bool Disposed { get; private set; }

    public void Emit(LogEvent logEvent) => Events.Add(logEvent);

    public void Dispose() => Disposed = true;
}

public sealed class LoggingRedactionAndSafeErrorsTests
{
    private static readonly MessageTemplateParser Parser = new();

    [Fact]
    public void LogEventRedactor_StripsMarkerSecretsPersonalDataAndExceptionMessages()
    {
        const string markerPassword = "MARKER_PASSWORD_98765";
        const string markerToken = "MARKER_BEARER_TOKEN_ABCDEF1234567890";
        const string markerEmail = "secret.person@sankrav.test";
        const string markerPhone = "+919876543210";
        const string markerExceptionText = "LEAKED_SQL_SECRET_MARKER";

        var redactor = new LogEventRedactor(maskPersonalData: true);
        var properties = new List<LogEventProperty>
        {
            new("Password", new ScalarValue(markerPassword)),
            new("Email", new ScalarValue(markerEmail)),
            new("PhoneNumber", new ScalarValue(markerPhone)),
            new("AuthHeader", new ScalarValue($"Bearer {markerToken}")),
            new("CallbackUrl", new ScalarValue("https://accounts.sankrav.test/cb?code=SECRET_CODE_42&state=abc")),
            new("Nested", new StructureValue(
            [
                new LogEventProperty("ClientSecret", new ScalarValue("TOP_SECRET_CLIENT")),
                new LogEventProperty("SafeField", new ScalarValue("plain-safe-value")),
            ], "Payload")),
            new("Items", new SequenceValue([new ScalarValue(markerEmail), new ScalarValue(42)])),
            new("Map", new DictionaryValue(new Dictionary<ScalarValue, LogEventPropertyValue>
            {
                [new ScalarValue("ApiKey")] = new ScalarValue("API_KEY_MARKER"),
                [new ScalarValue("Normal")] = new ScalarValue($"call {markerPhone}"),
            })),
        };

        var pgEx = new PostgresException("sensitive", "ERROR", "ERROR", "23505");
        var outer = new InvalidOperationException(markerExceptionText, pgEx);
        var raw = new LogEvent(
            DateTimeOffset.UtcNow,
            LogEventLevel.Error,
            outer,
            Parser.Parse($"Failed for {markerEmail} with password={markerPassword}"),
            properties);

        using var capturing = new CapturingSink();
        using var redacting = new RedactingSink(capturing, redactor);
        redacting.Emit(raw);

        var emitted = Assert.Single(capturing.Events);
        Assert.Null(emitted.Exception);
        Assert.True(emitted.Properties.ContainsKey("ExceptionTypes"));
        Assert.Equal("23505", ((ScalarValue)emitted.Properties["SqlState"]).Value);

        var serialized = emitted.RenderMessage(System.Globalization.CultureInfo.InvariantCulture)
            + string.Join(" ", emitted.Properties.Select(p => $"{p.Key}={p.Value}"));

        Assert.DoesNotContain(markerPassword, serialized, StringComparison.Ordinal);
        Assert.DoesNotContain(markerToken, serialized, StringComparison.Ordinal);
        Assert.DoesNotContain(markerEmail, serialized, StringComparison.Ordinal);
        Assert.DoesNotContain(markerPhone, serialized, StringComparison.Ordinal);
        Assert.DoesNotContain(markerExceptionText, serialized, StringComparison.Ordinal);
        Assert.DoesNotContain("TOP_SECRET_CLIENT", serialized, StringComparison.Ordinal);
        Assert.DoesNotContain("API_KEY_MARKER", serialized, StringComparison.Ordinal);
        Assert.DoesNotContain("SECRET_CODE_42", serialized, StringComparison.Ordinal);
        Assert.Contains("plain-safe-value", serialized, StringComparison.Ordinal);
    }

    [Fact]
    public void LogEventRedactor_PreservesCleanTextAndBoundsDepthAndLength()
    {
        var redactor = new LogEventRedactor(maskPersonalData: true);
        const string clean = "Readiness probe succeeded in 2ms";

        Assert.Same(clean, redactor.ScrubText(clean));
        Assert.Equal(string.Empty, redactor.ScrubText(string.Empty));

        var oversized = new string('a', LogEventRedactor.MaxStringLength + 50);
        var scrubbed = redactor.ScrubText(oversized);
        Assert.EndsWith(LogEventRedactor.Truncated, scrubbed, StringComparison.Ordinal);

        Assert.True(LogEventRedactor.IsCredentialName("x-api-key"));
        Assert.True(LogEventRedactor.IsPersonalDataName("user_email_address"));
        Assert.False(LogEventRedactor.IsCredentialName("StatusCode"));
        Assert.False(LogEventRedactor.IsPersonalDataName(""));
    }

    [Fact]
    public void BoundedDropLogBuffer_DropsOnOverflowWithBoundedMemory()
    {
        var redactor = new LogEventRedactor(maskPersonalData: true);
        var buffer = new BoundedDropLogBuffer(capacity: 16, redactor);
        var template = Parser.Parse("Event {Index}");

        for (var i = 0; i < 200; i++)
        {
            buffer.Emit(new LogEvent(
                DateTimeOffset.UtcNow,
                LogEventLevel.Information,
                null,
                template,
                [new LogEventProperty("Index", new ScalarValue(i))]));
        }

        Assert.Equal(16, buffer.AcceptedCount);
        Assert.Equal(184, buffer.DroppedCount);
        Assert.Equal(16, buffer.Drain().Count);
        Assert.Empty(buffer.Drain());
    }

    [Fact]
    public void SafeErrorFactory_SuppressesExceptionTextAndEchoedValues()
    {
        var sut = new SafeErrorFactory();

        var validationEx = new ValidationException(
        [
            new ValidationFailure("Password", "Password Secret1234 is weak", "Secret1234"),
            new ValidationFailure("Name", "Name is required", ""),
        ]);

        var validationError = sut.Create(validationEx, "trace-1");
        var argError = sut.Create(new ArgumentException("internal parameter leak"), "trace-2");
        var unauthError = sut.Create(new UnauthorizedAccessException("token leak"), "trace-3");
        var unexpectedError = sut.Create(new InvalidOperationException("database password leak"), "");

        Assert.Equal(400, validationError.Status);
        Assert.Equal(SafeErrorFactory.ValidationCode, validationError.Code);
        Assert.Equal("https://httpstatuses.com/400", validationError.Type);
        Assert.DoesNotContain("Secret1234", validationError.Errors![0].Description, StringComparison.Ordinal);
        Assert.Equal("Name is required", validationError.Errors![1].Description);

        Assert.Equal(400, argError.Status);
        Assert.DoesNotContain("internal parameter leak", argError.Title, StringComparison.Ordinal);

        Assert.Equal(401, unauthError.Status);
        Assert.Equal(500, unexpectedError.Status);
        Assert.Equal("unavailable", unexpectedError.TraceId);
        Assert.DoesNotContain("database password leak", unexpectedError.Title, StringComparison.Ordinal);
    }
}
