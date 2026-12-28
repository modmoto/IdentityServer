using IdentityServer.Quickstart.Register;
using System;
using Duende.IdentityServer.Models;
using System.Collections.Generic;
using Duende.IdentityServer;

namespace IdentityServer
{
    public static class Config
    {
        public static IEnumerable<IdentityResource> IdentityResources =>
            new IdentityResource[]
            { 
                new IdentityResources.OpenId(),
                new IdentityResources.Profile(),
                new IdentityResources.Email(),
                // Discord id and unique username, stored when the user signs in with Discord once
                new IdentityResource("discord", "Discord account", new[] { "discord_id", "discord_username" }),
                // roles of the user, e.g. "admin" (stored as user claim "role")
                new IdentityResource("roles", "Roles", new[] { "role" })
            };

        public static IEnumerable<ApiScope> ApiScopes =>
            new ApiScope[]
            {
                new ApiScope("pro-pair-api", "ProPair API"),
                new ApiScope("whats-for-dinner-api", "WhatsForDinner API"),
                new ApiScope("four-seasons-api", "FourSeasons API"),
                // shown on the consent page when an AI assistant asks for access
                new ApiScope("four-seasons-mcp", "Read and change your FourSeasons gardens"),
                new ApiScope("blindpick-api", "BlindPick API")
            };

        // access tokens for the ProPair API get the audience "pro-pair-api" and these user claims
        public static IEnumerable<ApiResource> ApiResources =>
            new ApiResource[]
            {
                new ApiResource("pro-pair-api", "ProPair API")
                {
                    Scopes = { "pro-pair-api" },
                    UserClaims = { "role", "given_name", "email" }
                },
                new ApiResource("whats-for-dinner-api", "WhatsForDinner API")
                {
                    Scopes = { "whats-for-dinner-api" },
                    UserClaims = { "role", "given_name", "email" }
                },
                new ApiResource("four-seasons-api", "FourSeasons API")
                {
                    Scopes = { "four-seasons-api" },
                    UserClaims = { "role", "given_name", "email" }
                },
                // MCP clients name the address of the server as "resource" (RFC 8707); it becomes the audience
                AssistantResource("https://4seasons.modmoto.dev/mcp"),
                AssistantResource("https://test.4seasons.modmoto.dev/mcp"),
                AssistantResource("http://localhost:5100/mcp"),
                new ApiResource("blindpick-api", "BlindPick API")
                {
                    Scopes = { "blindpick-api" },
                    UserClaims = { "role", "given_name", "email" }
                }
            };

        private static ApiResource AssistantResource(string url) => new(url, "FourSeasons for AI assistants")
        {
            Scopes = { "four-seasons-mcp" },
            UserClaims = { "role", "given_name" }
        };

        public static IEnumerable<Client> Clients =>
            new Client[]
            {
                new Client
                {
                    ClientId = "fading-flame",
                    ClientName = "Fading Flame",
                    ClientSecrets = { new Secret(Environment.GetEnvironmentVariable("FADING_FLAME_SECRET").Sha256()) },

                    AllowedGrantTypes = GrantTypes.Code,
            
                    RedirectUris = { "https://localhost:5000/signin-oidc", "https://fading-flame.com/signin-oidc", "https://test.fading-flame.com/signin-oidc" },
                    PostLogoutRedirectUris = { "https://localhost:5000/signout-callback-oidc", "https://fading-flame.com/signout-callback-oidc" , "https://test.fading-flame.com/signout-callback-oidc" },
    
                    AllowOfflineAccess = true,
                    RefreshTokenUsage = TokenUsage.ReUse,
                    RefreshTokenExpiration = TokenExpiration.Sliding,
                    AbsoluteRefreshTokenLifetime = 315360000, // 10 years, so clients stay logged in like Google
                    
                    AllowedScopes = new List<string>
                    {
                        IdentityServerConstants.StandardScopes.OpenId,
                        IdentityServerConstants.StandardScopes.Profile,
                        IdentityServerConstants.StandardScopes.Email,
                        IdentityServerConstants.StandardScopes.OfflineAccess,
                        "discord",
                        "roles"
                    }
                },

                // ProPair: Blazor WebAssembly logs in itself in the browser (public client, PKCE, no secret)
                // and calls its API with a JWT access token for "pro-pair-api".
                new Client
                {
                    ClientId = "pro-pair",
                    ClientName = "ProPair",
                    RequireClientSecret = false,
                    RequirePkce = true,

                    AllowedGrantTypes = GrantTypes.Code,

                    // stay signed in: every login gets a refresh token that is valid for a good year
                    // from the last use
                    AllowOfflineAccess = true,
                    RefreshTokenUsage = TokenUsage.ReUse,
                    RefreshTokenExpiration = TokenExpiration.Sliding,
                    SlidingRefreshTokenLifetime = 34560000, // 400 days
                    AbsoluteRefreshTokenLifetime = 315360000, // 10 years
                    UpdateAccessTokenClaimsOnRefresh = true, // new names and roles apply

                    RedirectUris =
                    {
                        "http://localhost:5054/authentication/login-callback",
                        "https://propair.modmoto.dev/authentication/login-callback",
                        "https://test.propair.modmoto.dev/authentication/login-callback"
                    },
                    PostLogoutRedirectUris =
                    {
                        "http://localhost:5054/authentication/logout-callback",
                        "https://propair.modmoto.dev/authentication/logout-callback",
                        "https://test.propair.modmoto.dev/authentication/logout-callback"
                    },
                    // the browser calls the token endpoint directly
                    AllowedCorsOrigins = { "http://localhost:5054", "https://propair.modmoto.dev", "https://test.propair.modmoto.dev" },

                    AllowedScopes = new List<string>
                    {
                        IdentityServerConstants.StandardScopes.OpenId,
                        IdentityServerConstants.StandardScopes.Profile,
                        IdentityServerConstants.StandardScopes.Email,
                        IdentityServerConstants.StandardScopes.OfflineAccess,
                        "discord",
                        "roles",
                        "pro-pair-api"
                    }
                },

                // WhatsForDinner: Blazor WebAssembly logs in itself in the browser (public client, PKCE, no secret)
                // and calls its API with a JWT access token for "whats-for-dinner-api".
                new Client
                {
                    ClientId = "whats-for-dinner",
                    ClientName = "WhatsForDinner",
                    RequireClientSecret = false,
                    RequirePkce = true,

                    AllowedGrantTypes = GrantTypes.Code,

                    // stay signed in: every login gets a refresh token that is valid for a good year
                    // from the last use
                    AllowOfflineAccess = true,
                    RefreshTokenUsage = TokenUsage.ReUse,
                    RefreshTokenExpiration = TokenExpiration.Sliding,
                    SlidingRefreshTokenLifetime = 34560000, // 400 days
                    AbsoluteRefreshTokenLifetime = 315360000, // 10 years
                    UpdateAccessTokenClaimsOnRefresh = true, // new names and roles apply

                    RedirectUris =
                    {
                        "http://localhost:5180/authentication/login-callback",
                        "https://whatsfordinner.modmoto.dev/authentication/login-callback",
                        "https://test.whatsfordinner.modmoto.dev/authentication/login-callback"
                    },
                    PostLogoutRedirectUris =
                    {
                        "http://localhost:5180/authentication/logout-callback",
                        "https://whatsfordinner.modmoto.dev/authentication/logout-callback",
                        "https://test.whatsfordinner.modmoto.dev/authentication/logout-callback"
                    },
                    // the browser calls the token endpoint directly
                    AllowedCorsOrigins = { "http://localhost:5180", "https://whatsfordinner.modmoto.dev", "https://test.whatsfordinner.modmoto.dev" },

                    AllowedScopes = new List<string>
                    {
                        IdentityServerConstants.StandardScopes.OpenId,
                        IdentityServerConstants.StandardScopes.Profile,
                        IdentityServerConstants.StandardScopes.Email,
                        IdentityServerConstants.StandardScopes.OfflineAccess,
                        "discord",
                        "roles",
                        "whats-for-dinner-api"
                    }
                },

                // FourSeasons: Blazor WebAssembly logs in itself in the browser (public client, PKCE, no secret)
                // and calls its API with a JWT access token for "four-seasons-api".
                new Client
                {
                    ClientId = "four-seasons",
                    ClientName = "FourSeasons",
                    RequireClientSecret = false,
                    RequirePkce = true,

                    AllowedGrantTypes = GrantTypes.Code,

                    // stay signed in: every login gets a refresh token that is valid for a good year
                    // from the last use
                    AllowOfflineAccess = true,
                    RefreshTokenUsage = TokenUsage.ReUse,
                    RefreshTokenExpiration = TokenExpiration.Sliding,
                    SlidingRefreshTokenLifetime = 34560000, // 400 days
                    AbsoluteRefreshTokenLifetime = 315360000, // 10 years
                    UpdateAccessTokenClaimsOnRefresh = true, // new names and roles apply

                    RedirectUris =
                    {
                        "http://localhost:5100/authentication/login-callback",
                        "https://4seasons.modmoto.dev/authentication/login-callback",
                        "https://test.4seasons.modmoto.dev/authentication/login-callback"
                    },
                    PostLogoutRedirectUris =
                    {
                        "http://localhost:5100/authentication/logout-callback",
                        "https://4seasons.modmoto.dev/authentication/logout-callback",
                        "https://test.4seasons.modmoto.dev/authentication/logout-callback"
                    },
                    // the browser calls the token endpoint directly
                    AllowedCorsOrigins = { "http://localhost:5100", "https://4seasons.modmoto.dev", "https://test.4seasons.modmoto.dev" },

                    AllowedScopes = new List<string>
                    {
                        IdentityServerConstants.StandardScopes.OpenId,
                        IdentityServerConstants.StandardScopes.Profile,
                        IdentityServerConstants.StandardScopes.Email,
                        IdentityServerConstants.StandardScopes.OfflineAccess,
                        "discord",
                        "roles",
                        "four-seasons-api"
                    }
                },

                // AI assistant (Claude or ChatGPT connector) working on a user's gardens through the MCP server of FourSeasons:
                // public client with PKCE; the user signs in here and agrees, the assistant never sees credentials
                new Client
                {
                    ClientId = AiAssistant.ClientId,
                    ClientName = "your AI assistant (FourSeasons)",
                    RequireClientSecret = false,
                    RequirePkce = true,
                    RequireConsent = true,

                    AllowedGrantTypes = GrantTypes.Code,

                    AllowOfflineAccess = true,
                    RefreshTokenUsage = TokenUsage.ReUse,
                    RefreshTokenExpiration = TokenExpiration.Sliding,
                    SlidingRefreshTokenLifetime = 7776000, // 90 days without use end the access
                    AbsoluteRefreshTokenLifetime = 34560000, // 400 days
                    UpdateAccessTokenClaimsOnRefresh = true,

                    // checked by AiAssistantRedirectUriValidator
                    RedirectUris = AiAssistant.RedirectUris,

                    AllowedScopes = new List<string>
                    {
                        IdentityServerConstants.StandardScopes.OpenId,
                        IdentityServerConstants.StandardScopes.Profile,
                        IdentityServerConstants.StandardScopes.OfflineAccess,
                        "four-seasons-mcp"
                    }
                },

                // BlindPick: Blazor WebAssembly logs in itself in the browser (public client, PKCE, no secret)
                // and calls its API with a JWT access token for "blindpick-api".
                new Client
                {
                    ClientId = "blindpick",
                    ClientName = "BlindPick",
                    RequireClientSecret = false,
                    RequirePkce = true,

                    AllowedGrantTypes = GrantTypes.Code,

                    // stay signed in: every login gets a refresh token that is valid for a good year
                    // from the last use
                    AllowOfflineAccess = true,
                    RefreshTokenUsage = TokenUsage.ReUse,
                    RefreshTokenExpiration = TokenExpiration.Sliding,
                    SlidingRefreshTokenLifetime = 34560000, // 400 days
                    AbsoluteRefreshTokenLifetime = 315360000, // 10 years
                    UpdateAccessTokenClaimsOnRefresh = true, // new names and roles apply

                    RedirectUris =
                    {
                        "http://localhost:5180/authentication/login-callback",
                        "https://blindpick.modmoto.dev/authentication/login-callback",
                        "https://test.blindpick.modmoto.dev/authentication/login-callback"
                    },
                    PostLogoutRedirectUris =
                    {
                        "http://localhost:5180/authentication/logout-callback",
                        "https://blindpick.modmoto.dev/authentication/logout-callback",
                        "https://test.blindpick.modmoto.dev/authentication/logout-callback"
                    },
                    // the browser calls the token endpoint directly
                    AllowedCorsOrigins = { "http://localhost:5180", "https://blindpick.modmoto.dev", "https://test.blindpick.modmoto.dev" },

                    AllowedScopes = new List<string>
                    {
                        IdentityServerConstants.StandardScopes.OpenId,
                        IdentityServerConstants.StandardScopes.Profile,
                        IdentityServerConstants.StandardScopes.Email,
                        IdentityServerConstants.StandardScopes.OfflineAccess,
                        "discord",
                        "roles",
                        "blindpick-api"
                    }
                }
            };
    }
}