using System;

namespace IdentityServer.Quickstart.Mail
{
    public class LinkAccountMail : MailModelBase
    {
        public string Name { get; }
        public string ConfirmLink { get; }

        public LinkAccountMail(string name, string email, string facebookId, string token, string returnUrl) : base("Confirm sign in with Facebook")
        {
            Name = name;
            ConfirmLink = $"https://{Environment.GetEnvironmentVariable("IDENTITY_BASE_URI")}/External/ConfirmLink?email={Uri.EscapeDataString(email)}" +
                          $"&facebookId={Uri.EscapeDataString(facebookId)}&token={Uri.EscapeDataString(token)}&returnUrl={Uri.EscapeDataString(returnUrl)}";
        }
    }
}
