using System;
using System.Threading;
using System.Threading.Tasks;
using AspNetCore.Identity.Mongo.Model;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using MongoDB.Bson;
using MongoDB.Driver;

namespace IdentityServer.Quickstart.Account
{
    /// <summary>Deletes accounts whose email was never confirmed, on every start and then once a day.</summary>
    public class UnconfirmedAccountCleanup : BackgroundService
    {
        private static readonly TimeSpan KeepFor = TimeSpan.FromDays(7);

        // before this day people could sign in without confirming their email, so older accounts may be in use
        private static readonly DateTime ConfirmationMandatorySince = new(2026, 11, 28, 0, 0, 0, DateTimeKind.Utc);

        private readonly IServiceProvider _services;
        private readonly ILogger<UnconfirmedAccountCleanup> _logger;

        public UnconfirmedAccountCleanup(IServiceProvider services, ILogger<UnconfirmedAccountCleanup> logger)
        {
            _services = services;
            _logger = logger;
        }

        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            using var timer = new PeriodicTimer(TimeSpan.FromDays(1));
            do
            {
                // a failure must not stop the service, the next run tries again
                try
                {
                    await DeleteExpiredAccounts(stoppingToken);
                }
                catch (Exception e) when (!stoppingToken.IsCancellationRequested)
                {
                    _logger.LogError(e, "Could not delete unconfirmed accounts");
                }
            } while (await timer.WaitForNextTickAsync(stoppingToken));
        }

        private async Task DeleteExpiredAccounts(CancellationToken cancellationToken)
        {
            using var scope = _services.CreateScope();
            var users = scope.ServiceProvider.GetRequiredService<IMongoCollection<MongoUser>>();

            var by = Builders<MongoUser>.Filter;
            // the id contains the time the account was created. Older accounts are reviewed by an admin under
            // /admin/suggestions
            var expired = by.And(
                UnconfirmedAccounts.NeverUsed(),
                by.Gte(u => u.Id, ObjectId.GenerateNewId(ConfirmationMandatorySince)),
                by.Lt(u => u.Id, ObjectId.GenerateNewId(DateTime.UtcNow - KeepFor)));

            // one command, so an account that gets confirmed in the meantime is not deleted
            var result = await users.DeleteManyAsync(expired, cancellationToken);
            if (result.DeletedCount > 0)
            {
                _logger.LogInformation("Deleted {Count} unconfirmed accounts", result.DeletedCount);
            }
        }
    }
}
