using System.Text.RegularExpressions;
using System.Xml.Linq;
using Microsoft.Extensions.Logging;

namespace Epp.Otp.Providers;

// Cellcom (cellsms.cellcom.co.il) authenticates with a username/password pair plus an
// allow-listed source IP (no OAuth support), so this adapter uses apiKey mode. Both
// SendSmsEx and MakeSmsTtsCall are legacy ASMX endpoints that return XML/plain-text over
// HTTP GET, not JSON, so SendJsonAsync isn't used here - the transport is implemented directly.
public sealed class CellcomProvider : PhoneProviderBase
{
    // Must match setup/providers/cellcom.json's authentication.identityKeyVaultSecretName / keyVaultSecretName.
    private const string IdentitySecretName = "cellcom-username";
    private const string SecretName = "cellcom-password";
    private static readonly XNamespace Ns = "http://sms.cellcom.co.il/smsgate/";

    private readonly ISecretResolver _secrets;

    public CellcomProvider() => _secrets = new SecretResolver();

    internal CellcomProvider(ISecretResolver secrets) => _secrets = secrets;

    public override string Name => "cellcom";
    public override string AuthenticationMode => "apiKey";

    public override async Task<ProviderCredentials> FetchCredentialsAsync(
        AppConfig config, CancellationToken cancellationToken = default)
    {
        var identityTask = _secrets.ResolveAsync(IdentitySecretName, cancellationToken);
        var secretTask = _secrets.ResolveAsync(SecretName, cancellationToken);
        await Task.WhenAll(identityTask, secretTask).ConfigureAwait(false);
        var identity = identityTask.Result;
        var secret = secretTask.Result;
        if (string.IsNullOrWhiteSpace(identity) || string.IsNullOrWhiteSpace(secret))
            throw new InvalidOperationException("provider credential unavailable");
        return new ProviderCredentials("apiKey", Secret: secret, Identity: identity);
    }

    public override async Task<ProviderResult> SendOtpAsync(
        string channel, string endpoint, OtpDelivery delivery, ProviderCredentials credentials,
        IEnv env, HttpClient client, int timeoutMs, ILogger? logger = null)
    {
        if (channel is not ("sms" or "voice"))
            throw new ProviderSendException(502);

        var target = NormalizePhoneNumber(delivery.PhoneNumber);
        if (target is null)
            throw new ProviderSendException(502);

        using var request = channel == "voice"
            ? BuildVoiceRequest(endpoint, target, delivery, credentials, env)
            : BuildSmsRequest(endpoint, target, delivery, credentials, env);

        using var cts = new CancellationTokenSource(timeoutMs);
        string body;
        try
        {
            using var response = await client
                .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cts.Token)
                .ConfigureAwait(false);
            body = await response.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
                return new ProviderResult(Outcome.Fail, false, (int)response.StatusCode)
                {
                    FailureReason = "provider_http_error",
                };
        }
        catch (OperationCanceledException)
        {
            throw new ProviderSendException(504);
        }
        catch
        {
            throw new ProviderSendException(502);
        }

        return channel == "voice" ? MapVoiceResponse(body) : MapSmsResponse(body);
    }

    private static HttpRequestMessage BuildSmsRequest(
        string endpoint, string target, OtpDelivery delivery, ProviderCredentials credentials, IEnv env)
    {
        var source = env.Get("CELLCOM_SMS_SOURCE") ?? string.Empty;
        var query = "username=" + Uri.EscapeDataString(credentials.Identity ?? string.Empty)
            + "&password=" + Uri.EscapeDataString(credentials.Secret ?? string.Empty)
            + "&target=" + Uri.EscapeDataString(target)
            + "&source=" + Uri.EscapeDataString(source)
            + "&message=" + Uri.EscapeDataString(delivery.Message ?? string.Empty)
            + "&pushUrl="
            + "&validity=0"
            + "&replace=false"
            + "&immediate=false"
            + "&isBinary=false"
            + "&deliveryReceipt=false"
            + "&maxSegments=20";
        return new HttpRequestMessage(HttpMethod.Get, endpoint + "?" + query);
    }

    private static HttpRequestMessage BuildVoiceRequest(
        string endpoint, string target, OtpDelivery delivery, ProviderCredentials credentials, IEnv env)
    {
        var source = env.Get("CELLCOM_VOICE_SOURCE") ?? string.Empty;
        var text = VoiceMessage.Build(delivery.Message ?? string.Empty, delivery.Otp);
        var query = "username=" + Uri.EscapeDataString(credentials.Identity ?? string.Empty)
            + "&password=" + Uri.EscapeDataString(credentials.Secret ?? string.Empty)
            + "&source=" + Uri.EscapeDataString(source)
            + "&target=" + Uri.EscapeDataString(target)
            + "&text=" + Uri.EscapeDataString(text)
            + "&callbackUrl="
            + "&id=" + Uri.EscapeDataString(delivery.CorrelationId ?? delivery.MessageId);
        return new HttpRequestMessage(HttpMethod.Get, endpoint + "?" + query);
    }

    // Verified live against the real endpoint: HTTP 200 with
    // <ArrayOfSendSmsAck><SendSmsAck><Success>/<ErrorCode>/<ErrorDesc></SendSmsAck></ArrayOfSendSmsAck>.
    // TODO: once Cellcom supplies the full error-code table, branch specific codes to Outcome.Block
    // instead of folding every non-success into Outcome.Fail.
    private static ProviderResult MapSmsResponse(string body)
    {
        try
        {
            var ack = XDocument.Parse(body).Descendants(Ns + "SendSmsAck").FirstOrDefault();
            if (ack is null) return Unrecognized();
            var success = string.Equals(
                ack.Element(Ns + "Success")?.Value, "true", StringComparison.OrdinalIgnoreCase);
            var code = ack.Element(Ns + "ErrorCode")?.Value;
            var messageId = ack.Element(Ns + "MessageId")?.Value;
            return new ProviderResult(
                success ? Outcome.Continue : Outcome.Fail, true, 200, messageId, ProviderStatusCode: code)
            {
                FailureReason = success ? null : "provider_rejected",
            };
        }
        catch
        {
            return Unrecognized();
        }
    }

    // MakeSmsTtsCall returns a bare <string>. The only shape verified live so far is the shared
    // error convention "<code>: <description>" (e.g. "130: Bad username or password or IP address").
    // No verified success example exists yet, so a response with no recognizable "<code>:" prefix
    // is treated as accepted. TODO: tighten this once Cellcom confirms the exact success string.
    private static ProviderResult MapVoiceResponse(string body)
    {
        try
        {
            var text = XDocument.Parse(body).Root?.Value ?? body;
            var match = Regex.Match(text, @"^\s*(-?\d+)\s*:");
            if (!match.Success) return new ProviderResult(Outcome.Continue, true, 200);
            var code = match.Groups[1].Value;
            var success = code == "0";
            return new ProviderResult(success ? Outcome.Continue : Outcome.Fail, true, 200, ProviderStatusCode: code)
            {
                FailureReason = success ? null : "provider_rejected",
            };
        }
        catch
        {
            return Unrecognized();
        }
    }

    private static ProviderResult Unrecognized() =>
        new(Outcome.Fail, false, 200) { FailureReason = "unrecognized_provider_status" };

    // Cellcom accepts "digits only" numbers in national or international form - strip the "+"
    // (and any other non-digit characters) from the E.164 number Microsoft Entra ID supplies.
    private static string? NormalizePhoneNumber(string? phoneNumber)
    {
        if (string.IsNullOrWhiteSpace(phoneNumber)) return null;
        var digits = Regex.Replace(phoneNumber, @"[^\d]", "");
        return digits.Length is >= 7 and <= 15 ? digits : null;
    }
}
