using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Duende.IdentityServer.Configuration;
using Duende.IdentityServer.Validation;

namespace IdentityServer.Quickstart.Register
{
    // the one client all AI assistants share; only Claude and ChatGPT may receive its codes
    public static class AiAssistant
    {
        public const string ClientId = "four-seasons-ai";

        // ChatGPT uses its own callback per connector
        private const string ChatGptConnector = "https://chatgpt.com/connector/oauth/";

        public static readonly string[] RedirectUris =
        {
            "https://claude.ai/api/mcp/auth_callback",
            "https://claude.com/api/mcp/auth_callback",
            "https://chatgpt.com/connector_platform_oauth_redirect"
        };

        public static bool IsRedirectUri(string uri) =>
            uri != null && (RedirectUris.Contains(uri) ||
                            uri.StartsWith(ChatGptConnector, StringComparison.Ordinal) &&
                            uri.Length > ChatGptConnector.Length &&
                            uri.Substring(ChatGptConnector.Length).All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'));
    }

    public class AiAssistantRedirectUriValidator : StrictRedirectUriValidator
    {
        public AiAssistantRedirectUriValidator(IdentityServerOptions options) : base(options)
        {
        }

        public override async Task<bool> IsRedirectUriValidAsync(RedirectUriValidationContext context, CancellationToken ct) =>
            context.Client.ClientId == AiAssistant.ClientId
                ? AiAssistant.IsRedirectUri(context.RequestedUri)
                : await base.IsRedirectUriValidAsync(context, ct);
    }
}
