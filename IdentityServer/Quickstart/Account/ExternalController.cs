using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using AspNet.Security.OAuth.Discord;
using AspNetCore.Identity.Mongo.Model;
using Duende.IdentityServer;
using Duende.IdentityServer.Events;
using Duende.IdentityServer.Services;
using Duende.IdentityServer.Stores;
using Duende.IdentityModel;
using IdentityServer.Quickstart.Mail;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Facebook;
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
        private readonly IMailService _mailService;

        public ExternalController(
            UserManager<MongoUser> userManager,
            IIdentityServerInteractionService interaction,
            IClientStore clientStore,
            IEventService events,
            ILogger<ExternalController> logger,
            IMailService mailService)
        {
            _userManager = userManager;
            _interaction = interaction;
            _clientStore = clientStore;
            _logger = logger;
            _events = events;
            _mailService = mailService;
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
            // prefer the display name ("name"), Discord puts its unique username into ClaimTypes.Name
            var name = (externalUser.FindFirst(JwtClaimTypes.Name) ?? externalUser.FindFirst(ClaimTypes.Name))?.Value ?? email;

            MongoUser user;
            if (provider == FacebookDefaults.AuthenticationScheme)
            {
                // Facebook doesn't tell whether it verified the address, so before the first sign in the person
                // proves by mail that it is theirs. This also applies to accounts that are confirmed already.
                user = await _userManager.FindByLoginAsync(provider, providerUserId);
                if (user == null)
                {
                    await HttpContext.SignOutAsync(IdentityServerConstants.ExternalCookieAuthenticationScheme);
                    var requestedUrl = result.Properties.Items["returnUrl"];
                    if (string.IsNullOrEmpty(email))
                    {
                        ViewData["ReturnUrl"] = requestedUrl;
                        return View("ExternalError", "Facebook did not share an email address with us, so we cannot sign you in with it. If you declined to share it, remove this app in your Facebook settings and try again.");
                    }

                    return await SendLinkMail(providerUserId, email, name, requestedUrl);
                }
            }
            else
            {
                if (string.IsNullOrEmpty(email) || !emailVerified)
                {
                    // we only accept providers that verified the email, otherwise accounts could be hijacked by linking
                    await HttpContext.SignOutAsync(IdentityServerConstants.ExternalCookieAuthenticationScheme);
                    ViewData["ReturnUrl"] = result.Properties.Items["returnUrl"];
                    return View("ExternalError", "Your account does not have a verified email address, so we cannot sign you in with it.");
                }

                user = await FindOrCreateUser(provider, providerUserId, email, name);
            }

            if (provider == "Discord")
            {
                // apps like Fading Flame need to find people on Discord, so keep id and name on the user
                // (refreshed on every Discord login, the name can change)
                var username = externalUser.FindFirst(ClaimTypes.Name)?.Value;
                var discriminator = externalUser.FindFirst(DiscordAuthenticationConstants.Claims.Discriminator)?.Value;
                var tag = string.IsNullOrEmpty(discriminator) || discriminator == "0" ? username : $"{username}#{discriminator}";

                await SetUserClaim(user, "discord_id", providerUserId);
                if (!string.IsNullOrEmpty(tag))
                {
                    await SetUserClaim(user, "discord_username", tag);
                }
            }

            // issue authentication cookie for user, same lifetime as local logins
            // without the security stamp ASP.NET Identity rejects the cookie when it revalidates it (every 30 minutes)
            var securityStamp = await _userManager.GetSecurityStampAsync(user);
            var isuser = new IdentityServerUser(user.Id.ToString())
            {
                DisplayName = user.UserName,
                IdentityProvider = provider,
                AdditionalClaims = { new Claim(_userManager.Options.ClaimsIdentity.SecurityStampClaimType, securityStamp) },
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
        /// Target of the link in the confirmation mail. Opening it only shows a button, because mail scanners open
        /// links. The button posts to the same URL, which connects the Facebook login.
        /// </summary>
        [HttpGet, HttpPost]
        [AutoValidateAntiforgeryToken]
        public async Task<IActionResult> ConfirmLink(string email, string facebookId, string token, string returnUrl)
        {
            const string provider = FacebookDefaults.AuthenticationScheme;
            ViewData["ReturnUrl"] = returnUrl;

            if (email != null && facebookId != null && token != null)
            {
                if (await _userManager.FindByLoginAsync(provider, facebookId) != null)
                {
                    return View(true);
                }

                var user = await _userManager.FindByEmailAsync(email);
                if (user != null && await _userManager.VerifyUserTokenAsync(user, TokenOptions.DefaultProvider, LinkPurpose(facebookId), token))
                {
                    var confirmed = HttpMethods.IsPost(Request.Method);
                    if (confirmed)
                    {
                        await FindOrCreateUser(provider, facebookId, user.Email, user.UserName);
                    }

                    return View(confirmed);
                }
            }

            return View("~/Views/Account/ConfirmMail.cshtml", new ConfirmViewModel());
        }

        private async Task<IActionResult> SendLinkMail(string facebookId, string email, string name, string returnUrl)
        {
            // the token belongs to a user, so a new address gets its (unconfirmed, passwordless) account right away
            var user = await _userManager.FindByEmailAsync(email) ?? await CreateUser(email, name, false);
            // valid for 24 hours, a changed password or email voids it
            var token = await _userManager.GenerateUserTokenAsync(user, TokenOptions.DefaultProvider, LinkPurpose(facebookId));

            // always mail the stored address: another spelling can find the same account (e.g. "ſ" matches "s")
            var state = await _mailService.SendMail(user.Email, new LinkAccountMail(name, user.Email, facebookId, token, returnUrl));
            if (state != MailState.Sent)
            {
                ViewData["ReturnUrl"] = returnUrl;
                return View("ExternalError", "We could not send the confirmation mail. Please try again later or contact support.");
            }

            return View("~/Views/Account/ConfirmMail.cshtml", new ConfirmViewModel { MailSent = state });
        }

        private static string LinkPurpose(string facebookId) => $"link-facebook:{facebookId}";

        private async Task SetUserClaim(MongoUser user, string type, string value)
        {
            var existing = (await _userManager.GetClaimsAsync(user)).FirstOrDefault(c => c.Type == type);
            if (existing?.Value == value)
            {
                return;
            }

            var result = existing == null
                ? await _userManager.AddClaimAsync(user, new Claim(type, value))
                : await _userManager.ReplaceClaimAsync(user, existing, new Claim(type, value));
            if (!result.Succeeded)
            {
                throw new Exception($"Could not store claim {type}: " + string.Join(", ", result.Errors.Select(e => e.Description)));
            }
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
                // the address. Anybody can register an address they don't own, so the password may be somebody
                // else's: remove it (the owner can set one via "Forgot Password"). This also renews the security
                // stamp, which voids outstanding confirmation and reset links, and saves everything in one write.
                user.EmailConfirmed = true;
                var updated = await _userManager.RemovePasswordAsync(user);
                if (!updated.Succeeded)
                {
                    throw new Exception("Could not confirm email: " + string.Join(", ", updated.Errors.Select(e => e.Description)));
                }
            }

            user ??= await CreateUser(email, name, true);

            var added = await _userManager.AddLoginAsync(user, new UserLoginInfo(provider, providerUserId, provider));
            if (!added.Succeeded)
            {
                throw new Exception("Could not link external login: " + string.Join(", ", added.Errors.Select(e => e.Description)));
            }

            return user;
        }

        private async Task<MongoUser> CreateUser(string email, string name, bool emailConfirmed)
        {
            var user = new MongoUser
            {
                UserName = email,
                Email = email,
                EmailConfirmed = emailConfirmed,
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
