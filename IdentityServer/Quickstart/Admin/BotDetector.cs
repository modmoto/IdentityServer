using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

namespace IdentityServer.Quickstart.Admin
{
    /// <summary>
    /// Says why an account looks like it was registered by a bot. Only a hint for the admin, who decides what gets
    /// deleted.
    /// </summary>
    public static class BotDetector
    {
        // at least 15 letters in which a capital follows a small letter three times or more: "ZjaytVmIxLiKTnpr"
        private static readonly Regex RandomName = new(@"^(?=[A-Za-z]{15,}$)(?:.*?[a-z][A-Z]){3}");

        private static readonly Regex Link = new(@"://|www\.", RegexOptions.IgnoreCase);

        // mails to these arrive as text messages on a phone, nobody signs up with them
        private static readonly HashSet<string> SmsGateways = new(StringComparer.OrdinalIgnoreCase)
        {
            "vtext.com", "vzwpix.com", "tmomail.net", "txt.att.net", "mms.att.net", "messaging.sprintpcs.com",
            "pm.sprint.com", "email.uscc.net", "sms.cricketwireless.net", "msg.fi.google.com"
        };

        // Gmail ignores dots, so bots use them to register one inbox many times
        private const int SuspiciousGmailDots = 4;

        public static IReadOnlyList<string> Reasons(string name, string email)
        {
            var reasons = new List<string>();
            name = name?.Trim() ?? string.Empty;

            if (RandomName.IsMatch(name))
            {
                reasons.Add("Random name");
            }

            if (Link.IsMatch(name))
            {
                reasons.Add("Link in name");
            }

            if (name.Length > 0 && !name.Any(char.IsLetter))
            {
                reasons.Add("Name without letters");
            }

            var parts = (email ?? string.Empty).Split('@');
            if (parts.Length == 2)
            {
                if (SmsGateways.Contains(parts[1]))
                {
                    reasons.Add("SMS gateway address");
                }

                var isGmail = parts[1].Equals("gmail.com", StringComparison.OrdinalIgnoreCase) ||
                              parts[1].Equals("googlemail.com", StringComparison.OrdinalIgnoreCase);
                if (isGmail && parts[0].Count(c => c == '.') >= SuspiciousGmailDots)
                {
                    reasons.Add("Many dots in Gmail address");
                }
            }

            return reasons;
        }
    }
}
