using System.Collections.Generic;
using System.Linq;
using AspNetCore.Identity.Mongo.Model;
using Duende.IdentityModel;

namespace IdentityServer.Quickstart.Admin
{
    /// <summary>
    /// The admin roles, stored as user claim "role". Apps get them through the "roles" scope or their API's access
    /// token.
    /// </summary>
    public static class AdminRoles
    {
        public const string IdentityProvider = "admin-identity-provider";
        public const string FadingFlame = "admin-fading-flame";
        public const string ProPair = "admin-pro-pair";
        public const string BlindPick = "admin-blindpick";
        public const string WhatsForDinner = "admin-whats-for-dinner";
        public const string WhatsForDinnerPremium = "premium-whats-for-dinner";
        public const string FourSeasons = "admin-four-seasons";
        public const string FourSeasonsPremium = "premium-four-seasons";

        /// <summary>All roles that can be assigned in the admin UI, with their display names.</summary>
        public static readonly IReadOnlyDictionary<string, string> All = new Dictionary<string, string>
        {
            { IdentityProvider, "Admin Identity Provider" },
            { FadingFlame, "Admin Fading Flame" },
            { ProPair, "Admin ProPair" },
            { BlindPick, "Admin BlindPick" },
            { WhatsForDinner, "Admin WhatsForDinner" },
            { WhatsForDinnerPremium, "Premium WhatsForDinner" },
            { FourSeasons, "Admin FourSeasons" },
            { FourSeasonsPremium, "Premium FourSeasons" }
        };

        /// <summary>All role claims of the user, including ones that were added by hand in the database.</summary>
        public static IEnumerable<string> RolesOf(MongoUser user) =>
            user.Claims?.Where(c => c.ClaimType == JwtClaimTypes.Role).Select(c => c.ClaimValue)
            ?? Enumerable.Empty<string>();

        public static bool HasRole(MongoUser user, string role) => RolesOf(user).Contains(role);
    }
}
