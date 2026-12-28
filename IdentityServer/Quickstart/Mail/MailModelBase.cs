using System.Text;
using IdentityServer.Quickstart.Branding;
using Microsoft.AspNetCore.WebUtilities;

namespace IdentityServer.Quickstart.Mail
{
    public class MailModelBase
    {
        public MailModelBase(string subject, Brand brand)
        {
            Brand = brand;
            Subject = subject;
        }

        protected static string Encode(string resetToken)
        {
            // there is no return URL if somebody opened the page directly, not coming from an app
            var tokenGeneratedBytes = Encoding.UTF8.GetBytes(resetToken ?? string.Empty);
            var codeEncoded = WebEncoders.Base64UrlEncode(tokenGeneratedBytes);
            return codeEncoded;
        }

        public string Subject { get; }
        public Brand Brand { get; }
    }
}