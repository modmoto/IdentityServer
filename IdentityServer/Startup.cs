using System;
using Duende.IdentityServer;
using IdentityServer.Grants;
using IdentityServer.Quickstart.Account;
using IdentityServer.Quickstart.Admin;
using IdentityServer.Quickstart.Captcha;
using Microsoft.Extensions.Logging;
using MongoDB.Driver;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Facebook;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using AspNetCore.Identity.Mongo;
using AspNetCore.Identity.Mongo.Model;
using IdentityServer.Quickstart.Mail;
using Microsoft.AspNetCore.Identity;

namespace IdentityServer
{
    public class Startup
    {
        // expiry dates: https://developers.facebook.com/docs/graph-api/changelog/versions/
        private const string FacebookGraphVersion = "v26.0";

        public IWebHostEnvironment WebEnvironment { get; }

        public Startup(IWebHostEnvironment webEnvironment)
        {
            WebEnvironment = webEnvironment;
        }

        public void ConfigureServices(IServiceCollection services)
        {
            services.AddTransient<IMailService, MailService>();
            services.AddTransient<IMailRenderer, MailRenderer>();
            services.AddControllersWithViews();

            // captcha on the forms that send mails, so bots can't make us mail strangers
            services.AddSingleton(new TurnstileOptions
            {
                SiteKey = Environment.GetEnvironmentVariable("TURNSTILE_SITE_KEY"),
                SecretKey = Environment.GetEnvironmentVariable("TURNSTILE_SECRET_KEY")
            });
            services.AddHttpClient<TurnstileVerifier>(client => client.Timeout = TimeSpan.FromSeconds(10));
            services.AddHostedService<UnconfirmedAccountCleanup>();

            services.AddIdentityMongoDbProvider<MongoUser, MongoRole>(identityOptions =>
            {
                identityOptions.Password.RequireNonAlphanumeric = false;
                identityOptions.Password.RequireUppercase = false;
                identityOptions.User.RequireUniqueEmail = true;
            }, mongoIdentityOptions => {
                mongoIdentityOptions.ConnectionString = Environment.GetEnvironmentVariable("MONGO_DB_CONNECTION_STRING");
            }).AddDefaultTokenProviders();

            // Data Protection encrypts the login cookie ("remember me"). Without persisted keys every
            // new container gets fresh keys and silently rejects the old cookie, so users must log in again.
            services.AddDataProtection()
                .PersistKeysToFileSystem(new System.IO.DirectoryInfo(System.IO.Path.Combine(WebEnvironment.ContentRootPath, "dataprotection-keys")))
                .SetApplicationName("IdentityServer");

            var mongoUrl = new MongoUrl(Environment.GetEnvironmentVariable("MONGO_DB_CONNECTION_STRING"));
            services.AddSingleton(_ =>
            {
                var database = new MongoClient(mongoUrl).GetDatabase(mongoUrl.DatabaseName ?? "default");
                MongoPersistedGrantStore.CreateIndexes(database);
                return database;
            });

            services.AddIdentityServer(options =>
                {
                    options.EmitStaticAudienceClaim = true;
                })
                .AddInMemoryIdentityResources(Config.IdentityResources)
                .AddInMemoryApiScopes(Config.ApiScopes)
                .AddInMemoryApiResources(Config.ApiResources)
                .AddInMemoryClients(Config.Clients)
                .AddPersistedGrantStore<MongoPersistedGrantStore>()
                .AddAspNetIdentity<MongoUser>();

            // admin UI under /admin, signed in with the normal login cookie
            services.AddAuthorization(options => options.AddPolicy(IdentityProviderAdminPolicy.Name, policy => policy
                .RequireAuthenticatedUser()
                .AddRequirements(new IdentityProviderAdminRequirement())));
            services.AddScoped<IAuthorizationHandler, IdentityProviderAdminHandler>();
            services.AddHostedService<AdminRoleSeeder>();

            var authentication = services.AddAuthentication()
                .AddGoogle("Google", "Google", options =>
                {
                    options.SignInScheme = IdentityServerConstants.ExternalCookieAuthenticationScheme;
                    options.ClientId = Environment.GetEnvironmentVariable("GOOGLE_CLIENT_ID");
                    options.ClientSecret = Environment.GetEnvironmentVariable("GOOGLE_CLIENT_SECRET");
                    // keep Google's email_verified flag so we only trust verified addresses
                    options.ClaimActions.MapJsonKey("email_verified", "email_verified");
                })
                .AddDiscord("Discord", "Discord", options =>
                {
                    options.SignInScheme = IdentityServerConstants.ExternalCookieAuthenticationScheme;
                    options.ClientId = Environment.GetEnvironmentVariable("DISCORD_CLIENT_ID");
                    options.ClientSecret = Environment.GetEnvironmentVariable("DISCORD_CLIENT_SECRET");
                    // the email scope is needed to get the address and Discord's "verified" flag
                    options.Scope.Add("email");
                    options.ClaimActions.MapJsonKey("email_verified", "verified");
                    // display name; the handler only maps the unique username
                    options.ClaimActions.MapJsonKey("name", "global_name");
                });

            // only registered once the Facebook app exists: without id and secret the handler fails every request
            var facebookClientId = Environment.GetEnvironmentVariable("FACEBOOK_CLIENT_ID");
            var facebookClientSecret = Environment.GetEnvironmentVariable("FACEBOOK_CLIENT_SECRET");
            if (!string.IsNullOrEmpty(facebookClientId) && !string.IsNullOrEmpty(facebookClientSecret))
            {
                authentication.AddFacebook(FacebookDefaults.AuthenticationScheme, "Facebook", options =>
                {
                    options.SignInScheme = IdentityServerConstants.ExternalCookieAuthenticationScheme;
                    options.ClientId = facebookClientId;
                    options.ClientSecret = facebookClientSecret;
                    // the package pins an older Graph API version, which Meta switches off after about two years
                    options.AuthorizationEndpoint = $"https://www.facebook.com/{FacebookGraphVersion}/dialog/oauth";
                    options.TokenEndpoint = $"https://graph.facebook.com/{FacebookGraphVersion}/oauth/access_token";
                    options.UserInformationEndpoint = $"https://graph.facebook.com/{FacebookGraphVersion}/me";
                    // "Cancel" in Facebook's dialog goes back to the sign-in page instead of failing
                    options.Events.OnAccessDenied = context =>
                    {
                        string returnUrl = null;
                        context.Properties?.Items.TryGetValue("returnUrl", out returnUrl);
                        context.Response.Redirect($"/Account/Login?returnUrl={Uri.EscapeDataString(returnUrl ?? "~/")}");
                        context.HandleResponse();
                        return System.Threading.Tasks.Task.CompletedTask;
                    };
                });
            }
        }

        public void Configure(IApplicationBuilder app)
        {
            if (WebEnvironment.IsDevelopment())
            {
                app.UseDeveloperExceptionPage();
            }

            if (!app.ApplicationServices.GetRequiredService<TurnstileOptions>().Enabled)
            {
                app.ApplicationServices.GetRequiredService<ILogger<Startup>>().LogWarning(
                    "TURNSTILE_SITE_KEY or TURNSTILE_SECRET_KEY is missing, registration and password reset have no captcha");
            }

            app.UseStaticFiles();
            app.UseRouting();
            
            // this is so caddy can forward to http and the openid config is fine
            app.Use((context, next) =>
            {
                context.Request.Scheme = "https";
                return next();
            });
            app.UseIdentityServer();
            app.UseAuthorization();
            
            app.UseEndpoints(endpoints =>
            {
                endpoints.MapDefaultControllerRoute();
            });
        }
    }
}
