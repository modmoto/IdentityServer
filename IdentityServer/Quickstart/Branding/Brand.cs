using System.Linq;

namespace IdentityServer.Quickstart.Branding
{
    /// <summary>Colors of a mail: mail clients ignore stylesheets, so they are inlined.</summary>
    public record MailStyle(string Background, string Card, string Text, string Muted, string Line, string Accent,
        string AccentText, string Font, string HeadingFont, int Radius);

    /// <summary>The look of the app a visitor comes from, used for its sign-in pages and mails.</summary>
    public record Brand(string Key, string Name, string Website, MailStyle Mail)
    {
        private const string SystemFont = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif";

        public bool IsDefault => Key == "modmoto";
        public bool IsDark => Key == "blindpick";

        // Fading Flame has a wide banner instead of an icon and a name
        public bool HasBanner => Key == "fading-flame";

        public string Icon => HasBanner ? $"/img/brands/{Key}.jpg" : IsDefault ? "/img/modmoto-identity.svg" : $"/img/brands/{Key}.svg";
        public string MailImage => IsDefault ? null : $"Views/Emails/brands/{Key}.{(HasBanner ? "jpg" : "png")}";

        public static readonly Brand Modmoto = new("modmoto", "modmoto", null, new MailStyle(
            "#f8f9fa", "#ffffff", "#212529", "#6c757d", "#e9ecef", "#007bff", "#ffffff", SystemFont, SystemFont, 8));

        public static readonly Brand FadingFlame = new("fading-flame", "Fading Flame", "https://fading-flame.com", new MailStyle(
            "#f7f7f7", "#ffffff", "#212529", "#6c757d", "#d6d5d5", "#1b6ec2", "#ffffff",
            "'Helvetica Neue', Helvetica, Arial, sans-serif", "'Helvetica Neue', Helvetica, Arial, sans-serif", 6));

        public static readonly Brand WhatsForDinner = new("whats-for-dinner", "Whats For Dinner", "https://whatsfordinner.modmoto.dev", new MailStyle(
            "#f7f8f5", "#ffffff", "#231a29", "#6b6272", "#e4e5df", "#c8184f", "#ffffff",
            "Inter, " + SystemFont, "Nunito, " + SystemFont, 16));

        public static readonly Brand FourSeasons = new("four-seasons", "FourSeasons", "https://4seasons.modmoto.dev", new MailStyle(
            "#f5f0e2", "#fffcf4", "#2c3527", "#74795f", "#e3dac0", "#4d7c3a", "#ffffff",
            "'Avenir Next', Avenir, 'Segoe UI', system-ui, sans-serif",
            "'Iowan Old Style', 'Palatino Linotype', Palatino, Georgia, serif", 14));

        public static readonly Brand BlindPick = new("blindpick", "BlindPick", "https://blindpick.modmoto.dev", new MailStyle(
            "#04070d", "#0a1424", "#dff6ff", "#7f9bb3", "#163a52", "#38e8ff", "#04070d",
            "'Segoe UI', system-ui, -apple-system, 'Helvetica Neue', sans-serif",
            "'Segoe UI', system-ui, -apple-system, 'Helvetica Neue', sans-serif", 6));

        public static readonly Brand ProPair = new("pro-pair", "ProPair", "https://propair.modmoto.dev", new MailStyle(
            "#f6f7f9", "#ffffff", "#1d2330", "#6b7385", "#dde1e8", "#2b5fd9", "#ffffff", SystemFont, SystemFont, 10));

        private static readonly Brand[] Apps = { FadingFlame, WhatsForDinner, FourSeasons, BlindPick, ProPair };

        // AI assistants sign in to FourSeasons with their own client
        public static Brand ForClient(string clientId) =>
            clientId == Register.AiAssistant.ClientId ? FourSeasons : Apps.FirstOrDefault(b => b.Key == clientId) ?? Modmoto;
    }
}
