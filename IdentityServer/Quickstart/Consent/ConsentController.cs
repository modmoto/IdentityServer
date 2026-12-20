using System;
using System.Linq;
using System.Threading.Tasks;
using Duende.IdentityServer.Models;
using Duende.IdentityServer.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace IdentityServer.Quickstart.Consent
{
    public record ConsentViewModel(string ReturnUrl, string ClientName, string RedirectHost, string[] Permissions);

    // asked before a client with RequireConsent (an AI assistant) gets access in the name of the user
    [SecurityHeaders]
    [Authorize]
    public class ConsentController : Controller
    {
        private readonly IIdentityServerInteractionService _interaction;

        public ConsentController(IIdentityServerInteractionService interaction)
        {
            _interaction = interaction;
        }

        [HttpGet]
        public async Task<IActionResult> Index(string returnUrl)
        {
            var context = await _interaction.GetAuthorizationContextAsync(returnUrl, HttpContext.RequestAborted);
            if (context == null) return View("Error");

            var permissions = context.ValidatedResources.Resources.ApiScopes.Select(s => s.DisplayName ?? s.Name)
                .Concat(context.ValidatedResources.Resources.IdentityResources.Select(r => r.DisplayName ?? r.Name));
            if (context.ValidatedResources.Resources.OfflineAccess)
                permissions = permissions.Append("Stay connected while you are away");

            return View(new ConsentViewModel(returnUrl, context.Client.ClientName ?? context.Client.ClientId,
                new Uri(context.RedirectUri).Host, permissions.ToArray()));
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Index(string returnUrl, string button)
        {
            var context = await _interaction.GetAuthorizationContextAsync(returnUrl, HttpContext.RequestAborted);
            if (context == null) return View("Error");

            await _interaction.GrantConsentAsync(context, button == "allow"
                ? new ConsentResponse { ScopesValuesConsented = context.ValidatedResources.RawScopeValues }
                : new ConsentResponse { Error = InteractionError.AccessDenied }, HttpContext.RequestAborted);
            return Redirect(returnUrl);
        }
    }
}
