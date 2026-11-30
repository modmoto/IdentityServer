using System;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using AspNetCore.Identity.Mongo.Model;
using Duende.IdentityModel;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace IdentityServer.Quickstart.Admin
{
    /// <summary>Makes sure on every start that the owner can open the admin UI.</summary>
    public class AdminRoleSeeder : IHostedService
    {
        private const string AdminEmail = "simonheiss87@gmail.com";

        private readonly IServiceProvider _services;
        private readonly ILogger<AdminRoleSeeder> _logger;

        public AdminRoleSeeder(IServiceProvider services, ILogger<AdminRoleSeeder> logger)
        {
            _services = services;
            _logger = logger;
        }

        public async Task StartAsync(CancellationToken cancellationToken)
        {
            // a failure here must not keep the sign-in service from starting
            try
            {
                using var scope = _services.CreateScope();
                var userManager = scope.ServiceProvider.GetRequiredService<UserManager<MongoUser>>();

                var user = await userManager.FindByEmailAsync(AdminEmail);
                // never give the role to an unconfirmed account, anybody can register an address they don't own
                if (user is not { EmailConfirmed: true })
                {
                    _logger.LogWarning(
                        "No confirmed account for the initial admin yet. Register and confirm it, then restart to get the role {Role}",
                        AdminRoles.IdentityProvider);
                    return;
                }

                if (AdminRoles.HasRole(user, AdminRoles.IdentityProvider))
                {
                    return;
                }

                var result = await userManager.AddClaimAsync(user,
                    new Claim(JwtClaimTypes.Role, AdminRoles.IdentityProvider));
                if (!result.Succeeded)
                {
                    _logger.LogError("Could not give the initial admin its role: {Errors}",
                        string.Join(", ", result.Errors.Select(e => e.Description)));
                    return;
                }

                _logger.LogInformation("Gave the initial admin the role {Role}", AdminRoles.IdentityProvider);
            }
            catch (Exception e)
            {
                _logger.LogError(e, "Could not make sure that the initial admin has its role");
            }
        }

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }
}
