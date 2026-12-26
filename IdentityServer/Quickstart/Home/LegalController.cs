using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace IdentityServer.Quickstart.Home
{
    [AllowAnonymous]
    public class LegalController : Controller
    {
        [HttpGet("/imprint")]
        public IActionResult Imprint() => View(Operator.FromEnvironment());

        [HttpGet("/privacy")]
        public IActionResult Privacy() => View(Operator.FromEnvironment());
    }
}
