using System.Threading.Tasks;
using AspNetCore.Identity.Mongo.Model;
using Duende.IdentityModel;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using MongoDB.Bson;

namespace IdentityServer.Quickstart.Admin
{
    public static class IdentityProviderAdminPolicy
    {
        public const string Name = "IdentityProviderAdmin";
    }

    public class IdentityProviderAdminRequirement : IAuthorizationRequirement
    {
    }

    /// <summary>
    /// Looks the role up in the database on every request. The login cookie lives for years, so a removed role or
    /// a deleted account has to take effect without a new login.
    /// </summary>
    public class IdentityProviderAdminHandler : AuthorizationHandler<IdentityProviderAdminRequirement>
    {
        private readonly UserManager<MongoUser> _userManager;

        public IdentityProviderAdminHandler(UserManager<MongoUser> userManager)
        {
            _userManager = userManager;
        }

        protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context,
            IdentityProviderAdminRequirement requirement)
        {
            var id = context.User.FindFirst(JwtClaimTypes.Subject)?.Value;
            if (!ObjectId.TryParse(id, out _))
            {
                return;
            }

            var user = await _userManager.FindByIdAsync(id);
            if (user is { EmailConfirmed: true } && AdminRoles.HasRole(user, AdminRoles.IdentityProvider))
            {
                context.Succeed(requirement);
            }
        }
    }
}
