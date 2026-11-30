using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Duende.IdentityServer.Models;
using Duende.IdentityServer.Stores;
using MongoDB.Bson.Serialization.Attributes;
using MongoDB.Driver;

namespace IdentityServer.Grants
{
    /// <summary>
    /// Keeps refresh tokens (and the other grants) in the database. Without it they live in memory only and every
    /// new container signs everybody out.
    /// </summary>
    public class MongoPersistedGrantStore : IPersistedGrantStore
    {
        private readonly IMongoCollection<GrantDocument> _grants;

        public MongoPersistedGrantStore(IMongoDatabase database)
        {
            _grants = database.GetCollection<GrantDocument>("PersistedGrants");
        }

        /// <summary>Lets the database throw away grants that can no longer be used.</summary>
        public static void CreateIndexes(IMongoDatabase database)
        {
            var grants = database.GetCollection<GrantDocument>("PersistedGrants");
            var index = Builders<GrantDocument>.IndexKeys;
            grants.Indexes.CreateMany(new[]
            {
                new CreateIndexModel<GrantDocument>(index.Ascending(g => g.Expiration),
                    new CreateIndexOptions { ExpireAfter = TimeSpan.Zero }),
                new CreateIndexModel<GrantDocument>(index.Ascending(g => g.SubjectId).Ascending(g => g.ClientId))
            });
        }

        public Task StoreAsync(PersistedGrant grant, CancellationToken ct) =>
            _grants.ReplaceOneAsync(g => g.Key == grant.Key, GrantDocument.From(grant),
                new ReplaceOptions { IsUpsert = true }, ct);

        public async Task<PersistedGrant> GetAsync(string key, CancellationToken ct)
        {
            var found = await _grants.Find(g => g.Key == key).FirstOrDefaultAsync(ct);
            return found?.ToGrant();
        }

        public async Task<IReadOnlyCollection<PersistedGrant>> GetAllAsync(PersistedGrantFilter filter,
            CancellationToken ct)
        {
            var found = await _grants.Find(Matching(filter)).ToListAsync(ct);
            return found.Select(g => g.ToGrant()).ToList();
        }

        public Task RemoveAsync(string key, CancellationToken ct) => _grants.DeleteOneAsync(g => g.Key == key, ct);

        public Task RemoveAllAsync(PersistedGrantFilter filter, CancellationToken ct) =>
            _grants.DeleteManyAsync(Matching(filter), ct);

        private static FilterDefinition<GrantDocument> Matching(PersistedGrantFilter filter)
        {
            var by = Builders<GrantDocument>.Filter;
            var all = new List<FilterDefinition<GrantDocument>>();
            if (!string.IsNullOrWhiteSpace(filter.SubjectId)) all.Add(by.Eq(g => g.SubjectId, filter.SubjectId));
            if (!string.IsNullOrWhiteSpace(filter.SessionId)) all.Add(by.Eq(g => g.SessionId, filter.SessionId));
            if (!string.IsNullOrWhiteSpace(filter.ClientId)) all.Add(by.Eq(g => g.ClientId, filter.ClientId));
            // the lists are empty, not null, when unused: "in nothing" would never match
            if (filter.ClientIds?.Any() == true) all.Add(by.In(g => g.ClientId, filter.ClientIds));
            if (!string.IsNullOrWhiteSpace(filter.Type)) all.Add(by.Eq(g => g.Type, filter.Type));
            if (filter.Types?.Any() == true) all.Add(by.In(g => g.Type, filter.Types));
            // an empty filter would match every grant
            if (all.Count == 0) throw new ArgumentException("A grant filter must name something.", nameof(filter));
            return by.And(all);
        }

        private class GrantDocument
        {
            [BsonId] public string Key { get; set; }
            public string Type { get; set; }
            public string SubjectId { get; set; }
            public string SessionId { get; set; }
            public string ClientId { get; set; }
            public string Description { get; set; }
            public DateTime CreationTime { get; set; }
            public DateTime? Expiration { get; set; }
            public DateTime? ConsumedTime { get; set; }
            public string Data { get; set; }

            public static GrantDocument From(PersistedGrant grant) => new GrantDocument
            {
                Key = grant.Key,
                Type = grant.Type,
                SubjectId = grant.SubjectId,
                SessionId = grant.SessionId,
                ClientId = grant.ClientId,
                Description = grant.Description,
                CreationTime = grant.CreationTime,
                Expiration = grant.Expiration,
                ConsumedTime = grant.ConsumedTime,
                Data = grant.Data
            };

            public PersistedGrant ToGrant() => new PersistedGrant
            {
                Key = Key,
                Type = Type,
                SubjectId = SubjectId,
                SessionId = SessionId,
                ClientId = ClientId,
                Description = Description,
                CreationTime = CreationTime,
                Expiration = Expiration,
                ConsumedTime = ConsumedTime,
                Data = Data
            };
        }
    }
}
