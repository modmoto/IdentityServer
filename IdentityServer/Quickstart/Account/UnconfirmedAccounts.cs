using AspNetCore.Identity.Mongo.Model;
using Duende.IdentityModel;
using Microsoft.AspNetCore.Identity;
using MongoDB.Driver;

namespace IdentityServer.Quickstart.Account
{
    public static class UnconfirmedAccounts
    {
        /// <summary>
        /// Accounts that never confirmed their email and that nobody did anything with: no external login and no
        /// role. Only these may be deleted without looking at them one by one.
        /// </summary>
        public static FilterDefinition<MongoUser> NeverUsed()
        {
            var by = Builders<MongoUser>.Filter;
            return by.And(
                by.Eq(u => u.EmailConfirmed, false),
                by.Exists("Logins.0", false),
                by.Exists("Roles.0", false),
                by.Not(by.ElemMatch(u => u.Claims,
                    Builders<IdentityUserClaim<string>>.Filter.Eq(c => c.ClaimType, JwtClaimTypes.Role))));
        }
    }
}
