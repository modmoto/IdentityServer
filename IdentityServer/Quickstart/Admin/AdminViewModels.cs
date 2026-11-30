using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;

namespace IdentityServer.Quickstart.Admin
{
    public class UserListViewModel
    {
        public static readonly int[] PageSizes = { 10, 20, 50, 100, 500 };
        public const int DefaultPageSize = 20;

        public string Search { get; set; }
        public int PageNumber { get; set; }
        public int PageSize { get; set; }
        public int TotalPages { get; set; }
        public long TotalCount { get; set; }
        public IReadOnlyList<UserListItem> Users { get; set; }
    }

    public class UserListItem
    {
        public string Id { get; set; }
        public string Name { get; set; }
        public string Email { get; set; }
        public bool EmailConfirmed { get; set; }
        public string DiscordUsername { get; set; }
        public IReadOnlyList<string> Roles { get; set; }
        public bool IsSelf { get; set; }
    }

    public class SuggestionsViewModel
    {
        /// <summary>Accounts that look like bots, selected for deletion.</summary>
        public IReadOnlyList<SuggestionItem> Suspicious { get; set; }

        /// <summary>The other never used accounts, only deleted if the admin selects them.</summary>
        public IReadOnlyList<SuggestionItem> Others { get; set; }
    }

    public class SuggestionItem
    {
        public string Id { get; set; }
        public string Name { get; set; }
        public string Email { get; set; }
        public DateTime Created { get; set; }
        public IReadOnlyList<string> Reasons { get; set; }
    }

    public class UserInputModel
    {
        public string Name { get; set; }

        [Required, EmailAddress]
        public string Email { get; set; }

        [Display(Name = "Email confirmed")]
        public bool EmailConfirmed { get; set; }

        public List<string> Roles { get; set; } = new();

        /// <summary>The list page to go back to.</summary>
        public string ReturnUrl { get; set; }
    }

    public class UserEditViewModel : UserInputModel
    {
        public string Id { get; set; }
        public bool IsSelf { get; set; }
        public string DisplayName { get; set; }
        public string UserName { get; set; }
        public bool HasPassword { get; set; }
        public IReadOnlyList<string> ExternalLogins { get; set; }
        public string DiscordUsername { get; set; }
        public string DiscordId { get; set; }

        /// <summary>Role claims that are not managed here; they are kept as they are.</summary>
        public IReadOnlyList<string> OtherRoles { get; set; }
    }

    public class DeleteUserModalModel
    {
        public string Id { get; set; }
        public string DisplayName { get; set; }
        public string Email { get; set; }
        public string ReturnUrl { get; set; }
    }
}
