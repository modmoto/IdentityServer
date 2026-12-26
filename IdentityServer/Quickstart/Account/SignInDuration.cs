using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Duende.IdentityServer;
using Duende.IdentityServer.Services;
using Duende.IdentityServer.Validation;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;

namespace IdentityServer.Quickstart.Account
{
    /// <summary>Whether a sign-in outlives the browser session. Apps learn it from a claim in the identity token.</summary>
    public static class SignInDuration
    {
        public const string SessionOnlyClaim = "session_only";

        public static AuthenticationProperties Properties(bool rememberMe) => rememberMe
            ? new AuthenticationProperties { IsPersistent = true, AllowRefresh = true, ExpiresUtc = DateTimeOffset.UtcNow.AddYears(10) }
            : new AuthenticationProperties { IsPersistent = false, AllowRefresh = true };

        public static void Mark(IdentityServerUser user, bool rememberMe)
        {
            if (!rememberMe)
            {
                user.AdditionalClaims.Add(new Claim(SessionOnlyClaim, "true"));
            }
        }
    }

    public class SignInDurationClaimsService : DefaultClaimsService
    {
        public SignInDurationClaimsService(IProfileService profile, ILogger<DefaultClaimsService> logger) : base(profile, logger)
        {
        }

        public override async Task<IReadOnlyCollection<Claim>> GetIdentityTokenClaimsAsync(ClaimsPrincipal subject,
            ResourceValidationResult resources, bool includeAllIdentityClaims, ValidatedRequest request, CancellationToken ct)
        {
            var claims = await base.GetIdentityTokenClaimsAsync(subject, resources, includeAllIdentityClaims, request, ct);
            var sessionOnly = subject.FindFirst(SignInDuration.SessionOnlyClaim);
            return sessionOnly == null ? claims : [.. claims, new Claim(sessionOnly.Type, sessionOnly.Value)];
        }
    }
}
