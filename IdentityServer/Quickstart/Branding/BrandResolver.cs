using System;
using System.Text;
using System.Threading.Tasks;
using Duende.IdentityServer.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;

namespace IdentityServer.Quickstart.Branding
{
    public class BrandResolver
    {
        private readonly IIdentityServerInteractionService _interaction;

        public BrandResolver(IIdentityServerInteractionService interaction) => _interaction = interaction;

        public async Task<Brand> ForReturnUrl(string returnUrl, System.Threading.CancellationToken ct = default)
        {
            if (string.IsNullOrEmpty(returnUrl)) return Brand.Modmoto;

            var context = await _interaction.GetAuthorizationContextAsync(Plain(returnUrl), ct);
            return Brand.ForClient(context?.Client.ClientId);
        }

        /// <summary>The app behind the current page, taken from whatever the request carries about it.</summary>
        public async Task<Brand> ForRequest(HttpContext http, string returnUrl = null)
        {
            returnUrl ??= Value(http.Request, "returnUrl");
            if (returnUrl != null) return await ForReturnUrl(returnUrl, http.RequestAborted);

            var logoutId = Value(http.Request, "logoutId");
            if (logoutId != null)
                return Brand.ForClient((await _interaction.GetLogoutContextAsync(logoutId, http.RequestAborted))?.ClientId);

            var errorId = Value(http.Request, "errorId");
            if (errorId != null)
                return Brand.ForClient((await _interaction.GetErrorContextAsync(errorId, http.RequestAborted))?.ClientId);

            return Brand.Modmoto;
        }

        private static string Value(HttpRequest request, string key)
        {
            string value = request.Query[key];
            if (string.IsNullOrEmpty(value) && request.HasFormContentType) value = request.Form[key];
            return string.IsNullOrEmpty(value) ? null : value;
        }

        // mail links and the forms behind them carry the return URL base64url encoded
        private static string Plain(string returnUrl)
        {
            if (returnUrl.StartsWith('/') || returnUrl.StartsWith("http", StringComparison.Ordinal)) return returnUrl;

            try
            {
                return Encoding.UTF8.GetString(WebEncoders.Base64UrlDecode(returnUrl));
            }
            catch (FormatException)
            {
                return returnUrl;
            }
        }
    }
}
