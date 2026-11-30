using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using AspNetCore.Identity.Mongo.Model;
using Duende.IdentityModel;
using Duende.IdentityServer.Stores;
using IdentityServer.Quickstart.Account;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using MongoDB.Bson;
using MongoDB.Driver;

namespace IdentityServer.Quickstart.Admin
{
    /// <summary>User management for admins of the identity provider.</summary>
    [SecurityHeaders]
    [Authorize(Policy = IdentityProviderAdminPolicy.Name)]
    [AutoValidateAntiforgeryToken]
    [Route("admin")]
    public class AdminController : Controller
    {
        private const string DiscordIdClaim = "discord_id";
        private const string DiscordUsernameClaim = "discord_username";

        private readonly UserManager<MongoUser> _userManager;
        private readonly IMongoCollection<MongoUser> _users;
        private readonly IPersistedGrantStore _grants;
        private readonly ILogger<AdminController> _logger;

        public AdminController(
            UserManager<MongoUser> userManager,
            IMongoCollection<MongoUser> users,
            IPersistedGrantStore grants,
            ILogger<AdminController> logger)
        {
            _userManager = userManager;
            _users = users;
            _grants = grants;
            _logger = logger;
        }

        [HttpGet("")]
        public async Task<IActionResult> Index(string search, int pageNumber = 1,
            int pageSize = UserListViewModel.DefaultPageSize)
        {
            search = search?.Trim();
            if (!UserListViewModel.PageSizes.Contains(pageSize))
            {
                pageSize = UserListViewModel.DefaultPageSize;
            }

            var filter = Matching(search);
            var totalCount = await _users.CountDocumentsAsync(filter, cancellationToken: HttpContext.RequestAborted);
            var totalPages = (int)Math.Max(1, (totalCount + pageSize - 1) / pageSize);
            pageNumber = Math.Clamp(pageNumber, 1, totalPages);

            var users = await _users.Find(filter)
                .Sort(Builders<MongoUser>.Sort.Ascending(u => u.NormalizedEmail).Ascending(u => u.Id))
                .Skip((pageNumber - 1) * pageSize)
                .Limit(pageSize)
                .ToListAsync(HttpContext.RequestAborted);

            var self = User.FindFirst(JwtClaimTypes.Subject)?.Value;

            return View(new UserListViewModel
            {
                Search = search,
                PageNumber = pageNumber,
                PageSize = pageSize,
                TotalPages = totalPages,
                TotalCount = totalCount,
                Users = users.Select(user => new UserListItem
                {
                    Id = user.Id.ToString(),
                    Name = ClaimOf(user, JwtClaimTypes.GivenName),
                    Email = user.Email,
                    EmailConfirmed = user.EmailConfirmed,
                    DiscordUsername = ClaimOf(user, DiscordUsernameClaim),
                    Roles = AdminRoles.RolesOf(user).ToList(),
                    IsSelf = user.Id.ToString() == self
                }).ToList()
            });
        }

        [HttpGet("users/{id}")]
        public async Task<IActionResult> Edit(string id, string returnUrl)
        {
            var user = await FindUser(id);
            if (user == null)
            {
                return UserNotFound(returnUrl);
            }

            return View(BuildEditViewModel(user, new UserInputModel
            {
                Name = ClaimOf(user, JwtClaimTypes.GivenName),
                Email = user.Email,
                EmailConfirmed = user.EmailConfirmed,
                Roles = AdminRoles.RolesOf(user).ToList(),
                ReturnUrl = returnUrl
            }));
        }

        [HttpPost("users/{id}")]
        public async Task<IActionResult> Edit(string id, UserInputModel input)
        {
            var user = await FindUser(id);
            if (user == null)
            {
                return UserNotFound(input.ReturnUrl);
            }

            // show the page again with what was entered, but keep the heading etc. of the stored user
            var vm = BuildEditViewModel(user, input);

            if (IsSelf(user))
            {
                // don't lock yourself out
                input.EmailConfirmed = true;
                input.Roles.Add(AdminRoles.IdentityProvider);
                vm.EmailConfirmed = true;
                ModelState.Remove(nameof(input.EmailConfirmed));
            }

            if (!ModelState.IsValid)
            {
                return View(vm);
            }

            var email = input.Email.Trim();
            if (email != user.Email)
            {
                // people log in with their email, so it is the user name as well
                user.Email = email;
                user.UserName = email;
            }

            user.EmailConfirmed = input.EmailConfirmed;
            user.Claims ??= new List<IdentityUserClaim<string>>();
            SetName(user, input.Name?.Trim());
            SetRoles(user, input.Roles);

            var result = await _userManager.UpdateAsync(user);
            if (!result.Succeeded)
            {
                foreach (var error in result.Errors)
                {
                    ModelState.AddModelError(error.Code, error.Description);
                }

                return View(vm);
            }

            _logger.LogInformation("Admin {Admin} changed user {User}", User.FindFirst(JwtClaimTypes.Subject)?.Value, id);
            TempData["Success"] = $"Saved {user.Email}.";
            return BackToList(input.ReturnUrl);
        }

        [HttpPost("users/{id}/delete")]
        public async Task<IActionResult> Delete(string id, string returnUrl)
        {
            var user = await FindUser(id);
            if (user == null)
            {
                return UserNotFound(returnUrl);
            }

            if (IsSelf(user))
            {
                TempData["Error"] = "You cannot delete your own account.";
                return BackToList(returnUrl);
            }

            var result = await _userManager.DeleteAsync(user);
            if (!result.Succeeded)
            {
                TempData["Error"] = $"Could not delete {user.Email}: " +
                                    string.Join(", ", result.Errors.Select(e => e.Description));
                return BackToList(returnUrl);
            }

            // refresh tokens etc. of the user
            await _grants.RemoveAllAsync(new PersistedGrantFilter { SubjectId = user.Id.ToString() },
                HttpContext.RequestAborted);

            _logger.LogInformation("Admin {Admin} deleted user {User}", User.FindFirst(JwtClaimTypes.Subject)?.Value, id);
            TempData["Success"] = $"Deleted {user.Email}.";
            return BackToList(returnUrl);
        }

        [HttpPost("delete-selected")]
        // room for far more checkboxes than the default of 1024 form values
        [RequestFormLimits(ValueCountLimit = 100_000)]
        public async Task<IActionResult> DeleteSelected(IFormCollection form, string returnUrl)
        {
            await DeleteUsers(form["ids"], Builders<MongoUser>.Filter.Empty);
            return BackToList(returnUrl);
        }

        [HttpGet("suggestions")]
        public async Task<IActionResult> Suggestions()
        {
            var users = await _users.Find(UnconfirmedAccounts.NeverUsed())
                .Sort(Builders<MongoUser>.Sort.Ascending(u => u.NormalizedEmail).Ascending(u => u.Id))
                .ToListAsync(HttpContext.RequestAborted);

            var items = users.Select(user => new SuggestionItem
            {
                Id = user.Id.ToString(),
                Name = ClaimOf(user, JwtClaimTypes.GivenName),
                Email = user.Email,
                Created = user.Id.CreationTime,
                Reasons = BotDetector.Reasons(ClaimOf(user, JwtClaimTypes.GivenName), user.Email)
            }).ToList();

            return View(new SuggestionsViewModel
            {
                Suspicious = items.Where(i => i.Reasons.Count > 0).ToList(),
                Others = items.Where(i => i.Reasons.Count == 0).ToList()
            });
        }

        [HttpPost("suggestions/delete")]
        [RequestFormLimits(ValueCountLimit = 100_000)]
        public async Task<IActionResult> DeleteSuggestions(IFormCollection form)
        {
            // checked again: somebody may have confirmed their email since the page was loaded
            await DeleteUsers(form["ids"], UnconfirmedAccounts.NeverUsed());
            return RedirectToAction(nameof(Suggestions));
        }

        /// <summary>Deletes the users with these ids that also match the condition, but never yourself.</summary>
        private async Task DeleteUsers(IEnumerable<string> ids, FilterDefinition<MongoUser> condition)
        {
            var by = Builders<MongoUser>.Filter;
            var admin = User.FindFirst(JwtClaimTypes.Subject)?.Value;
            var selected = ids.Distinct().ToList();
            var deleted = 0;

            // not cancelled with the request: closing the tab must not leave grants of deleted users behind
            foreach (var id in selected)
            {
                if (id == admin || !ObjectId.TryParse(id, out var userId))
                {
                    continue;
                }

                var result = await _users.DeleteOneAsync(by.And(by.Eq(u => u.Id, userId), condition));
                if (result.DeletedCount == 0)
                {
                    continue;
                }

                // refresh tokens etc. of the user
                await _grants.RemoveAllAsync(new PersistedGrantFilter { SubjectId = id }, CancellationToken.None);
                _logger.LogInformation("Admin {Admin} deleted user {User}", admin, id);
                deleted++;
            }

            TempData["Success"] = $"Deleted {deleted} user(s).";
            if (deleted < selected.Count)
            {
                TempData["Error"] = $"{selected.Count - deleted} selected user(s) were not deleted: they are gone already, " +
                                    "have changed in the meantime, or it is your own account.";
            }
        }

        /// <summary>Case insensitive "contains" on email, user name, name and Discord name, or the exact id.</summary>
        private static FilterDefinition<MongoUser> Matching(string search)
        {
            var by = Builders<MongoUser>.Filter;
            if (string.IsNullOrEmpty(search))
            {
                return by.Empty;
            }

            var pattern = new BsonRegularExpression(Regex.Escape(search), "i");
            var claim = Builders<IdentityUserClaim<string>>.Filter;
            var any = new List<FilterDefinition<MongoUser>>
            {
                by.Regex(u => u.Email, pattern),
                by.Regex(u => u.UserName, pattern),
                by.ElemMatch(u => u.Claims, claim.And(
                    claim.In(c => c.ClaimType, new[] { JwtClaimTypes.GivenName, DiscordUsernameClaim }),
                    claim.Regex(c => c.ClaimValue, pattern)))
            };

            if (ObjectId.TryParse(search, out var id))
            {
                any.Add(by.Eq(u => u.Id, id));
            }

            return by.Or(any);
        }

        private async Task<MongoUser> FindUser(string id) =>
            ObjectId.TryParse(id, out _) ? await _userManager.FindByIdAsync(id) : null;

        private bool IsSelf(MongoUser user) => user.Id.ToString() == User.FindFirst(JwtClaimTypes.Subject)?.Value;

        private IActionResult UserNotFound(string returnUrl)
        {
            TempData["Error"] = "This user does not exist (anymore).";
            return BackToList(returnUrl);
        }

        private IActionResult BackToList(string returnUrl) =>
            Url.IsLocalUrl(returnUrl) ? Redirect(returnUrl) : RedirectToAction(nameof(Index));

        private UserEditViewModel BuildEditViewModel(MongoUser user, UserInputModel input) => new()
        {
            Name = input.Name,
            Email = input.Email,
            EmailConfirmed = input.EmailConfirmed,
            Roles = input.Roles,
            ReturnUrl = input.ReturnUrl,
            Id = user.Id.ToString(),
            IsSelf = IsSelf(user),
            DisplayName = ClaimOf(user, JwtClaimTypes.GivenName) ?? user.Email,
            UserName = user.UserName,
            HasPassword = !string.IsNullOrEmpty(user.PasswordHash),
            ExternalLogins = user.Logins?.Select(l => l.LoginProvider).ToList() ?? new List<string>(),
            DiscordUsername = ClaimOf(user, DiscordUsernameClaim),
            DiscordId = ClaimOf(user, DiscordIdClaim),
            OtherRoles = AdminRoles.RolesOf(user).Where(r => !AdminRoles.All.ContainsKey(r)).ToList()
        };

        private static string ClaimOf(MongoUser user, string type) =>
            user.Claims?.FirstOrDefault(c => c.ClaimType == type)?.ClaimValue;

        private static void SetName(MongoUser user, string name)
        {
            if ((ClaimOf(user, JwtClaimTypes.GivenName) ?? "") == (name ?? ""))
            {
                return;
            }

            user.Claims.RemoveAll(c => c.ClaimType == JwtClaimTypes.GivenName);
            if (!string.IsNullOrEmpty(name))
            {
                user.Claims.Add(new IdentityUserClaim<string>
                    { ClaimType = JwtClaimTypes.GivenName, ClaimValue = name });
            }
        }

        /// <summary>Sets exactly the selected admin roles and leaves all other role claims alone.</summary>
        private static void SetRoles(MongoUser user, ICollection<string> selected)
        {
            foreach (var role in AdminRoles.All.Keys)
            {
                if (!selected.Contains(role))
                {
                    user.Claims.RemoveAll(c => c.ClaimType == JwtClaimTypes.Role && c.ClaimValue == role);
                }
                else if (!AdminRoles.HasRole(user, role))
                {
                    user.Claims.Add(new IdentityUserClaim<string>
                        { ClaimType = JwtClaimTypes.Role, ClaimValue = role });
                }
            }
        }
    }
}
