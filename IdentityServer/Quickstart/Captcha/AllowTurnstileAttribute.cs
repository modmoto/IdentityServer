using System;

namespace IdentityServer.Quickstart.Captcha
{
    /// <summary>For actions whose page shows the captcha: lets the Content Security Policy load it.</summary>
    [AttributeUsage(AttributeTargets.Method)]
    public class AllowTurnstileAttribute : Attribute
    {
    }
}
