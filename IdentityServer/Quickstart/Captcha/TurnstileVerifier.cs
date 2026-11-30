using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace IdentityServer.Quickstart.Captcha
{
    /// <summary>Keys of the Cloudflare Turnstile widget. Without both of them the captcha is switched off.</summary>
    public class TurnstileOptions
    {
        public string SiteKey { get; init; }
        public string SecretKey { get; init; }
        public bool Enabled => !string.IsNullOrEmpty(SiteKey) && !string.IsNullOrEmpty(SecretKey);
    }

    /// <summary>Asks Cloudflare whether the token the widget put into the form is genuine.</summary>
    public class TurnstileVerifier
    {
        /// <summary>Name of the form field the widget adds.</summary>
        public const string FormField = "cf-turnstile-response";

        private const string VerifyUrl = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

        private readonly HttpClient _httpClient;
        private readonly TurnstileOptions _options;
        private readonly ILogger<TurnstileVerifier> _logger;

        public TurnstileVerifier(HttpClient httpClient, TurnstileOptions options, ILogger<TurnstileVerifier> logger)
        {
            _httpClient = httpClient;
            _options = options;
            _logger = logger;
        }

        public async Task<bool> IsHuman(string token, CancellationToken cancellationToken)
        {
            if (!_options.Enabled)
            {
                return true;
            }

            if (string.IsNullOrEmpty(token))
            {
                return false;
            }

            try
            {
                var request = new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    ["secret"] = _options.SecretKey,
                    ["response"] = token
                });
                using var response = await _httpClient.PostAsync(VerifyUrl, request, cancellationToken);
                response.EnsureSuccessStatusCode();
                var result = await response.Content.ReadFromJsonAsync<VerifyResult>(cancellationToken);
                if (result?.Success == true)
                {
                    return true;
                }

                // a wrong secret key shows up here as "invalid-input-secret"
                _logger.LogWarning("Turnstile rejected a token: {Errors}",
                    string.Join(", ", result?.ErrorCodes ?? Array.Empty<string>()));
                return false;
            }
            catch (Exception e) when (e is HttpRequestException or TaskCanceledException or JsonException)
            {
                // if we can't check, nobody gets a mail
                _logger.LogError(e, "Could not verify a Turnstile token");
                return false;
            }
        }

        private class VerifyResult
        {
            [JsonPropertyName("success")]
            public bool Success { get; set; }

            [JsonPropertyName("error-codes")]
            public string[] ErrorCodes { get; set; }
        }
    }
}
