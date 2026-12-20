using System;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace IdentityServer.Quickstart.Register
{
    public class RegistrationRequest
    {
        [JsonPropertyName("redirect_uris")]
        public string[] RedirectUris { get; set; }
    }

    // OAuth dynamic client registration (RFC 7591), so nobody has to type a client id into Claude or ChatGPT.
    // Nothing is stored: whoever only sends callbacks of these assistants gets the shared public client.
    [AllowAnonymous]
    [Route("connect/register")]
    public class RegisterController : ControllerBase
    {
        [HttpPost]
        [IgnoreAntiforgeryToken]
        public IActionResult Register([FromBody] RegistrationRequest request)
        {
            var uris = request?.RedirectUris;
            if (uris == null || uris.Length == 0 || !Array.TrueForAll(uris, AiAssistant.IsRedirectUri))
                return BadRequest(new
                {
                    error = "invalid_redirect_uri",
                    error_description = "Only the callbacks of Claude and ChatGPT can be registered."
                });

            return StatusCode(201, new
            {
                client_id = AiAssistant.ClientId,
                redirect_uris = uris,
                grant_types = new[] { "authorization_code", "refresh_token" },
                response_types = new[] { "code" },
                token_endpoint_auth_method = "none"
            });
        }
    }
}
