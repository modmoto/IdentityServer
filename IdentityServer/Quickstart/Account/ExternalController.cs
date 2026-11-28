using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using AspNetCore.Identity.Mongo.Model;
using Duende.IdentityServer;
using Duende.IdentityServer.Events;
using Duende.IdentityServer.Services;
using Duende.IdentityServer.Stores;
using Duende.IdentityModel;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;

namespace IdentityServer.Quickstart.Account
{
    [SecurityHeaders]
    [AllowAnonymous]
    public class ExternalController : Controller
    {
        private readonly UserManager<MongoUser> _userManager;
        private readonly IIdentityServerInteractionService _interaction;
        private readonly IClientStore _clientStore;
        private readonly ILogger<ExternalController> _logger;
        private readonly IEventService _events;

        public ExternalController(
            UserManager<MongoUser> userManager,
            IIdentityServerInteractionService interaction,
            IClientStore clientStore,
            IEventService events,
            ILogger<ExternalController> logger)
        {
            _userManager = userManager;
            _interaction = interaction;
            _clientStore = clientStore;
            _logger = logger;
            _events = events;
        }

        /// <summary>
        /// initiate roundtrip to external authentication provider
        /// </summary>
        [HttpGet]
        public IActionResult Challenge(string scheme, string returnUrl)
        {
            if (string.IsNullOrEmpty(returnUrl)) returnUrl = "~/";

            // validate returnUrl - either it is a valid OIDC URL or back to a local page
            if (Url.IsLocalUrl(returnUrl) == false && _interaction.IsValidReturnUrl(returnUrl) == false)
            {
                // user might have clicked on a malicious link - should be logged
                throw new Exception("invalid return URL");
            }

            // start challenge and roundtrip the return URL and scheme
            var props = new AuthenticationProperties
            {
                RedirectUri = Url.Action(nameof(Callback)),
                Items =
                {
                    { "returnUrl", returnUrl },
                    { "scheme", scheme },
                }
            };

            return Challenge(props, scheme);
        }

        /// <summary>
        /// Post processing of external authentication
        /// </summary>
        [HttpGet]
        public async Task<IActionResult> Callback()
        {
            // read external identity from the temporary cookie
            var result = await HttpContext.AuthenticateAsync(IdentityServerConstants.ExternalCookieAuthenticationScheme);
            if (result?.Succeeded != true)
            {
                throw new Exception("External authentication error");
            }

            if (_logger.IsEnabled(LogLevel.Debug))
            {
                var externalClaims = result.Principal.Claims.Select(c => $"{c.Type}: {c.Value}");
                _logger.LogDebug("External claims: {@claims}", externalClaims);
            }

            var provider = result.Properties.Items["scheme"];
            var externalUser = result.Principal;

            // unique id of the user at the provider (sub for Google/OIDC)
            var userIdClaim = externalUser.FindFirst(JwtClaimTypes.Subject) ??
                              externalUser.FindFirst(ClaimTypes.NameIdentifier) ??
                              throw new Exception("Unknown userid");
            var providerUserId = userIdClaim.Value;

            // the Google handler maps email/name to the ClaimTypes URIs, not to the JWT short names
            var email = (externalUser.FindFirst(ClaimTypes.Email) ?? externalUser.FindFirst(JwtClaimTypes.Email))?.Value;
            // applies to every provider: it has to deliver an "email_verified" claim (OIDC providers send it in the
            // id token, OAuth handlers need a ClaimActions mapping). A JSON boolean arrives as "True", so parse it.
            var emailVerified = bool.TryParse(externalUser.FindFirst(JwtClaimTypes.EmailVerified)?.Value, out var verified) && verified;
            var name = (externalUser.FindFirst(ClaimTypes.Name) ?? externalUser.FindFirst(JwtClaimTypes.Name))?.Value ?? email;

            if (string.IsNullOrEmpty(email) || !emailVerified)
            {
                // we only accept providers that verified the email, otherwise accounts could be hijacked by linking
                await HttpContext.SignOutAsync(IdentityServerConstants.ExternalCookieAuthenticationScheme);
                ViewData["ReturnUrl"] = result.Properties.Items["returnUrl"];
                return View("ExternalError", "Your account does not have a verified email address, so we cannot sign you in with it.");
            }

            var user = await FindOrCreateUser(provider, providerUserId, email, name);

            // issue authentication cookie for user, same lifetime as local logins
            var isuser = new IdentityServerUser(user.Id.ToString())
            {
                DisplayName = user.UserName,
                IdentityProvider = provider,
            };

            var localSignInProps = new AuthenticationProperties
            {
                IsPersistent = true,
                AllowRefresh = true,
                ExpiresUtc = DateTimeOffset.UtcNow.AddYears(10),
            };
            ProcessLoginCallback(result, localSignInProps);

            await HttpContext.SignInAsync(isuser, localSignInProps);

            // delete temporary cookie used during external authentication
            await HttpContext.SignOutAsync(IdentityServerConstants.ExternalCookieAuthenticationScheme);

            // retrieve return URL
            var returnUrl = result.Properties.Items["returnUrl"] ?? "~/";

            // check if external login is in the context of an OIDC request
            var context = await _interaction.GetAuthorizationContextAsync(returnUrl, HttpContext.RequestAborted);
            await _events.RaiseAsync(new UserLoginSuccessEvent(provider, providerUserId, user.Id.ToString(), user.UserName, true, context?.Client.ClientId), HttpContext.RequestAborted);

            if (context != null && context.IsNativeClient())
            {
                // The client is native, so this change in how to
                // return the response is for better UX for the end user.
                return this.LoadingPage("Redirect", returnUrl);
            }

            return Redirect(returnUrl);
        }

        /// <summary>
        /// Finds the local user linked to this external login. If none exists, links an existing
        /// account with the same (verified) email or creates a new one.
        /// </summary>
        private async Task<MongoUser> FindOrCreateUser(string provider, string providerUserId, string email, string name)
        {
            var user = await _userManager.FindByLoginAsync(provider, providerUserId);
            if (user != null)
            {
                return user;
            }

            user = await _userManager.FindByEmailAsync(email);
            if (user != null && !user.EmailConfirmed)
            {
                // The local account never confirmed its email, but the provider just proved that this person owns
                // the address. Mark it confirmed and link the login; the password stays, so both logins keep working.
                user.EmailConfirmed = true;
                var updated = await _userManager.UpdateAsync(user);
                if (!updated.Succeeded)
                {
                    throw new Exception("Could not confirm email: " + string.Join(", ", updated.Errors.Select(e => e.Description)));
                }
            }

            if (user == null)
            {
                user = new MongoUser
                {
                    UserName = email,
                    Email = email,
                    EmailConfirmed = true,
                    Claims = new List<IdentityUserClaim<string>>
                    {
                        new() { ClaimType = JwtClaimTypes.GivenName, ClaimValue = name },
                    },
                };

                var created = await _userManager.CreateAsync(user);
                if (!created.Succeeded)
                {
                    throw new Exception("Could not create user: " + string.Join(", ", created.Errors.Select(e => e.Description)));
                }
            }

            var added = await _userManager.AddLoginAsync(user, new UserLoginInfo(provider, providerUserId, provider));
            if (!added.Succeeded)
            {
                throw new Exception("Could not link external login: " + string.Join(", ", added.Errors.Select(e => e.Description)));
            }

            return user;
        }

        // if the external login is OIDC-based, there are certain things we need to preserve to make logout work
        private void ProcessLoginCallback(AuthenticateResult externalResult, AuthenticationProperties localSignInProps)
        {
            // if the external provider issued an id_token, we'll keep it for signout
            var idToken = externalResult.Properties.GetTokenValue("id_token");
            if (idToken != null)
            {
                localSignInProps.StoreTokens(new[] { new AuthenticationToken { Name = "id_token", Value = idToken } });
            }
        }
    }
}
